{- | Message route/flag battery (acceptance case T-M01).

DG1: a tested row gains a @message-*@ route iff (a) its classic
counterpart route is tested, (b) the driver @FxMessage*@ arm serves
the mechanism (@src/Haskoki/Engine/Driver.hs:625-755@, never the
@unsupported fx@ fallthrough), and (c) 'initMessageOperation'
returns @CKR_OK@ under full caps with valid parameters. The
@CKF_MESSAGE_*@ flags match the routes, and @CKF_MULTI_MESSAGE@ says
that a @C_*MessageBegin@ takes the mechanism. GMAC withdrawal
(v0.5): @CKM_AES_GMAC@ keeps its @message-sign@ and
@message-verify@ routes (classic-shaped @CK_GCM_PARAMS@) but
advertises neither message flag, because PKCS#11 v3.2 defines no
message-API parameter shape for GMAC. The flag leg pins that exact
withdrawn state instead of the iff.

Legs (each a named tasty case):

* route rule: for every tested row and message family, the
  @message-*@ route is present iff the DG1 rule holds (missing and
  unearned routes both fail loudly);
* route init: every cataloged @message-*@ route initializes @CKR_OK@
  via 'initMessageOperation' under full caps;
* flag correspondence: every @CKF_MESSAGE_*@ flag (parsed from the
  generated @cbits/mech_catalog.inc@, the exact
  @C_GetMechanismInfo@ source) has its route and vice versa,
  except the withdrawn GCM and GMAC rows (flags absent, routes
  present, pinned exactly);
* multi: a row with a @CKF_MESSAGE_*@ flag has @CKF_MULTI_MESSAGE@
  iff one of its families can begin a message in parts;
* scratch mutation: an in-memory catalog copy with one flipped
  route, one flipped flag, and each re-advertised withdrawn flag
  must fail the rule/flag checks (the battery proves per run it
  is not blind; scratch discarded).

Recover legs (each a named tasty case, appended for task-m03):

* recover route rule: the @sign-recover@/@verify-recover@ routes
  are present iff the row is one of the DG3 pair
  (@CKM_RSA_X_509@, @CKM_RSA_PKCS@); missing and unearned routes
  both fail loudly, and the pair rows must exist;
* recover route init: every cataloged recover route initializes
  @CKR_OK@ through the classic funnel under full caps (the leg
  fails when no recover route is cataloged at all);
* recover flag correspondence: every @CKF_SIGN_RECOVER@ /
  @CKF_VERIFY_RECOVER@ flag (parsed from the generated
  @cbits/mech_catalog.inc@) has its route and vice versa, and
  the pair rows advertise both flags;
* recover refusals: every non-pair row refuses recover inits
  with the exact route-miss refusal.

CFB64 leg (appended for the CFB64 honest close):

* cfb64 kept: @CKM_AES_CFB64@ (@0x00002105@) stays an @inv|@
  row (DG5: the provider probe shows no CFB64 mode, and slicing
  CFB128 output is not CFB64 feedback). Pins the projection row,
  the registry absence (no behavior routes, no flags), and the
  exact classic-init refusal under full caps.

DG6 leg (appended for task-m05):

* closed set: the five DG6 pinned ids (oracle-pinned @0x403B@/@0x403C@,
  oracle-local @0x418@/@0x419@, oracle vendor @0x80000100@) refuse
  @(CKR_MECHANISM_INVALID, "unknown mechanism")@ through classic
  init under full caps. The enumeration is closed (an explicit
  fixed five-id set, length-pinned); no catalog row, no behavior
  routes, and no flags exist for any of them. Header-absent names
  without pinned ids are covered by the register rationale, not by
  invented rows.

Rule (b) mirrors the driver arms exactly through the same recipe
tables the driver's @is*Mech@ predicates wrap ('isJust'
@XRecipeFor@): message-cipher is GCM/cipher/(chacha-stream)/OAEP/X.509
(the classic CCM and ChaCha20-Poly1305 arms have no @FxMessageCipher@
counterpart, so those rows earn no route); message-sign/verify is the
17-family MAC/signature disjunction (the classic SSL3-MAC arm has no
@FxMessage*@ counterpart, so those two rows earn no route). Any
driver-arm drift fails loudly here as an unearned/missing route.
-}
{-# LANGUAGE OverloadedStrings #-}
module MessageFlagBatterySpec (spec) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.List (isInfixOf, nub, sort)
import qualified Data.Map.Strict as Map
import Data.Map.Strict (Map)
import Data.Maybe (fromMaybe, isJust)
import qualified Data.Text as T
import Data.Text (Text)
import qualified Data.Text.IO as TIO
import Data.Word (Word64)
import System.FilePath ((</>))
import System.Timeout (timeout)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase)

import Haskoki.Operation
  ( InitOutcome (..)
  , MsgFamily (..)
  , StepOutcome (..)
  , emptySessionOps
  , initMessageOperation
  , initOperation
  , isRsaPkcsCipherMech
  , msgFamilyOp
  , msgOperation
  )
import Haskoki.Operation.Message (MsgBegin (..), planMessageBegin)
import Haskoki.Recipe.CbcMac (cbcmacRecipeFor)
import Haskoki.Recipe.Chacha20 (Chacha20Recipe (..), chachaRecipeFor)
import Haskoki.Recipe.Cipher (cipherRecipeFor)
import Haskoki.Recipe.Cmac (cmacRecipeFor)
import Haskoki.Recipe.Des3Mac (des3macRecipeFor)
import Haskoki.Recipe.Dsa (dsaRecipeFor)
import Haskoki.Recipe.Ecdsa (ecdsaRecipeFor)
import Haskoki.Recipe.Eddsa (eddsaRecipeFor)
import Haskoki.Recipe.Gmac (gmacRecipeFor)
import Haskoki.Recipe.Hmac (hmacRecipeFor)
import Haskoki.Recipe.MessageAead (isMessageAead)
import Haskoki.Recipe.PqcSign (pqcSignRecipeFor)
import Haskoki.Recipe.Poly1305 (poly1305RecipeFor)
import Haskoki.Recipe.RsaOaep (rsaOaepRecipeFor)
import Haskoki.Recipe.RsaPkcs1 (rsaPkcs1RecipeFor)
import Haskoki.Recipe.RsaX509 (rsaX509RecipeFor)
import Haskoki.Recipe.RsaX931 (rsaX931RecipeFor)
import Haskoki.Recipe.RsaPss (rsaPssRecipeFor)
import Haskoki.Recipe.XcbcMac (xcbcRecipeFor)
import Haskoki.Registry
  ( MechanismId (..)
  , Operation (..)
  , behaviorRoutes
  , curatedRegistry
  , operationName
  )
import Haskoki.Types (ReturnCode (..))
import MechanismBattery
  ( MechRow (..)
  , opByLabel
  , packageRoot
  , parseHex
  , fixtureSession
  , fullEnv
  , paramsFor
  , argsFor
  , assertNoMismatches
  )

spec :: TestTree
spec = testGroup "message flag battery (T-M01)"
  [ testCase "route rule: message route iff DG1 holds" caseRouteRule
  , testCase "route init: every message route initializes CKR_OK" caseRouteInit
  , testCase "routeless init: classic-only rows refuse message init" caseRoutelessInit
  , testCase "flag correspondence: CKF_MESSAGE_* has its route and vice versa" caseFlags
  , testCase "CKF_MULTI_MESSAGE iff a message can begin in parts" caseMulti
  , testCase "scratch mutation: flipped route/flag fails per run" caseMutation
  , testCase "recover route rule: recover routes iff DG3 pair holds" caseRecoverRule
  , testCase "recover route init: every recover route initializes CKR_OK" caseRecoverInit
  , testCase "recover flag correspondence: CKF_*_RECOVER has its route and vice versa" caseRecoverFlags
  , testCase "recover refusals: non-pair mechanisms refuse recover" caseRecoverRefusals
  , testCase "CFB64 kept refusal: 0x00002105 refuses unknown-mechanism" caseCfb64Kept
  , testCase "DG6 closed set: pinned ids refuse unknown-mechanism" caseDg6ClosedSet
  ]

-- ---------------------------------------------------------------------------
-- Canonical projection + catalog include parsing
-- ---------------------------------------------------------------------------

-- | Load and parse the canonical projection's @mech|@ rows. Parse
-- failures are returned as mismatches (a malformed projection fails
-- loudly, never silently skips rows).
loadCatalog :: IO ([String], [MechRow])
loadCatalog = do
  root <- packageRoot
  content <- TIO.readFile (root </> "spec/mechanisms-canonical.txt")
  let ls = T.lines (T.strip content)
      hdrBad = ["bad projection header" | take 1 ls /= ["schema 1"]]
      mechLines = [l | l <- drop 1 ls, "mech|" `T.isPrefixOf` l]
      (mBad, mechs) = foldMap parseMechLine mechLines
  pure (hdrBad ++ mBad, mechs)
  where
    parseMechLine l = case T.splitOn "|" l of
      ["mech", wid, name, _aliases, _family, codec, _bounds, routes]
        | Just n <- parseHex wid
        , ops <- map (T.takeWhile (/= ':')) (T.splitOn ";" routes)
        , badOps <- [o | o <- ops, Map.notMember o opByLabel] ->
            if null badOps
              then ([], [MechRow n name codec
                         [opByLabel Map.! o | o <- ops]])
              else (["bad route ops " ++ show badOps ++ " in: " ++ T.unpack l], [])
      _ -> (["bad mech line: " ++ T.unpack l], [])

-- | Flags per mechanism id, parsed from the generated
-- @cbits/mech_catalog.inc@ (the exact @C_GetMechanismInfo@ source:
-- one @  { 0x..UL, minUL, maxUL, (unsigned long)(F | G) }, \/* NAME *\/ @
-- row per real-tested mechanism, or @0UL@ for the flag cell when the
-- row carries no flags).
loadFlags :: IO ([String], Map Word64 [Text], Text)
loadFlags = do
  root <- packageRoot
  content <- TIO.readFile (root </> "cbits/mech_catalog.inc")
  let rows = [l | l <- T.lines content, "  { 0x" `T.isPrefixOf` l]
      parsed = map parseIncLine rows
      bad = [e | Left e <- parsed]
      good = [g | Right g <- parsed]
  pure (bad, Map.fromList [(i, fs) | (i, fs, _) <- good], content)
  where
    parseIncLine l =
      case T.stripPrefix "  { " l of
        Nothing -> Left ("bad inc row: " ++ T.unpack l)
        Just rest -> case T.splitOn "UL," rest of
          [wid, _min, _max, flagCell] ->
            case parseHex (T.strip wid) of
              Nothing -> Left ("bad inc id: " ++ T.unpack l)
              Just n ->
                let cell = T.strip (T.takeWhile (/= '}') flagCell)
                in if cell == "0UL"
                   then Right (n, [], ())
                   else case T.stripPrefix "(unsigned long)(" cell of
                     Nothing -> Left ("bad inc flags: " ++ T.unpack l)
                     Just inner ->
                       let flags = [ T.strip f
                                   | f <- T.splitOn "|" (T.dropEnd 1 inner) ]
                       in if (not . all ("CKF_" `T.isPrefixOf`)) flags
                          then Left ("bad inc flags: " ++ T.unpack l)
                          else Right (n, flags, ())
          _ -> Left ("bad inc row cells: " ++ T.unpack l)

-- ---------------------------------------------------------------------------
-- DG1 rule (b): the driver FxMessage* arm serves the mechanism
-- ---------------------------------------------------------------------------

-- | Message-cipher service: the exact @FxMessageCipher@ mechanism
-- dispatch (@Driver.hs:628-643@) through the same recipe tables
-- the driver's predicates wrap (plus the raw-v1.5 production
-- predicate, which has no recipe table: the digest rows never
-- serve cipher). GCM takes the AEAD arm; block ciphers, the raw
-- ChaCha20 stream row, RSA-OAEP, RSA-X.509 and raw RSA PKCS#1 v1.5
-- take the cipher arms; CCM and ChaCha20-Poly1305 have no message
-- arm and fall through to @unsupported fx@.
msgCipherServed :: MechanismId -> Bool
msgCipherServed mid =
  isMessageAead mid
  || isJust (cipherRecipeFor mid)
  || isChachaStreamMech mid
  || isJust (rsaOaepRecipeFor mid)
  || isJust (rsaX509RecipeFor mid)
  || isRsaPkcsCipherMech mid
  where
    isChachaStreamMech m = case chachaRecipeFor m of
      Just r -> chachaName r == "CKM_CHACHA20"
      Nothing -> False

-- | Message-sign/verify service: the exact @FxMessageSign@ /
-- @FxMessageVerify@ mechanism dispatch (@Driver.hs:641-755@)
-- through the same recipe tables. The classic SSL3-MAC and HOTP
-- arms have no message counterpart: those rows fall through to
-- @unsupported fx@ (HOTP since v0.5: PKCS#11 v3.2 defines no
-- per-message parameter shape for it).
msgSignServed :: MechanismId -> Bool
msgSignServed mid =
  isJust (hmacRecipeFor mid)
  || isJust (cmacRecipeFor mid)
  || isJust (des3macRecipeFor mid)
  || isJust (cbcmacRecipeFor mid)
  || isJust (xcbcRecipeFor mid)
  || isJust (gmacRecipeFor mid)
  || isJust (poly1305RecipeFor mid)
  || isJust (rsaPkcs1RecipeFor mid)
  || isJust (rsaPssRecipeFor mid)
  || isJust (rsaX509RecipeFor mid)
  || isJust (rsaX931RecipeFor mid)
  || isJust (ecdsaRecipeFor mid)
  || isJust (dsaRecipeFor mid)
  || isJust (eddsaRecipeFor mid)
  || isJust (pqcSignRecipeFor mid)
  || isJust (pqcSignRecipeFor mid)

-- | The battery's key permits every operation, classic or not.
allOps :: [Operation]
allOps = [minBound .. maxBound]

-- | Rule (b) by family.
msgServed :: MsgFamily -> MechanismId -> Bool
msgServed MsgEncrypt = msgCipherServed
msgServed MsgDecrypt = msgCipherServed
msgServed MsgSign = msgSignServed
msgServed MsgVerify = msgSignServed

-- | Rule (c): 'initMessageOperation' returns @CKR_OK@ under full
-- caps with valid parameters.
msgInitOk :: MsgFamily -> MechanismId -> ByteString -> Bool
msgInitOk fam mid params =
  let (_, out) = initMessageOperation fam fullEnv emptySessionOps
        fixtureSession (argsFor allOps (msgFamilyOp fam) mid params)
  in ioCode out == CKR_OK

-- ---------------------------------------------------------------------------
-- Mismatch reporting
-- ---------------------------------------------------------------------------

-- | Run a case under a 120s wedge guard (pure planning over the
-- full catalog; generous).
guarded :: String -> IO () -> IO ()
guarded label act = do
  m <- timeout (120 * 1000000) act
  case m of
    Just () -> pure ()
    Nothing -> assertFailure (label ++ " wedged (120s timeout)")

-- ---------------------------------------------------------------------------
-- The battery
-- ---------------------------------------------------------------------------

-- | The DG1 rule per (row, family): present iff (a) classic tested
-- and (b) driver-served and (c) message-init OK.
checkRouteRule :: [MechRow] -> [String]
checkRouteRule mechs = concatMap checkOne mechs
  where
    checkOne row = concatMap (checkFam row) [minBound .. maxBound]
    checkFam row fam =
      let mid = MechanismId (mrId row)
          classic = msgFamilyOp fam
          msgOp = msgOperation fam
          tag = T.unpack (mrName row) ++ " " ++ show mid
                ++ " " ++ T.unpack (operationName msgOp)
          hasClassic = classic `elem` mrOps row
          served = msgServed fam mid
      in case paramsFor (mrCodec row) mid of
        Left err
          | hasClassic -> ["params: " ++ err ++ " at " ++ tag]
          | otherwise -> []
        Right params ->
          let ok = hasClassic && served && msgInitOk fam mid params
              present = msgOp `elem` mrOps row
          in case (ok, present) of
            (True, False) ->
              ["missing " ++ T.unpack (operationName msgOp)
               ++ " route at " ++ tag]
            (False, True) ->
              ["unearned " ++ T.unpack (operationName msgOp)
               ++ " route at " ++ tag
               ++ " (classic=" ++ show hasClassic
               ++ " served=" ++ show served ++ ")"]
            _ -> []

caseRouteRule :: IO ()
caseRouteRule = guarded "route-rule" $ do
  (parseBad, mechs) <- loadCatalog
  assertNoMismatches "route rule" (parseBad ++ checkRouteRule mechs)

-- | Every cataloged @message-*@ route initializes @CKR_OK@ through
-- the message funnel under full caps.
checkRouteInit :: [MechRow] -> [String]
checkRouteInit mechs = concatMap checkOne mechs
  where
    checkOne row = concatMap (checkFam row) [minBound .. maxBound]
    checkFam row fam =
      let mid = MechanismId (mrId row)
          msgOp = msgOperation fam
          tag = T.unpack (mrName row) ++ " " ++ show mid
                ++ " " ++ T.unpack (operationName msgOp)
      in if msgOp `notElem` mrOps row
         then []
         else case paramsFor (mrCodec row) mid of
           Left err -> ["params: " ++ err ++ " at " ++ tag]
           Right params ->
             let (_, out) = initMessageOperation fam fullEnv emptySessionOps
                   fixtureSession (argsFor allOps (msgFamilyOp fam) mid params)
                 want = (CKR_OK, ["initialized message " ++ show fam])
                 got = (ioCode out, ioReasons out)
             in ["init: want " ++ show want ++ ", got "
                 ++ show got ++ " at " ++ tag
                | got /= want]

caseRouteInit :: IO ()
caseRouteInit = guarded "route-init" $ do
  (parseBad, mechs) <- loadCatalog
  assertNoMismatches "route init" (parseBad ++ checkRouteInit mechs)

-- | The converse of 'checkRouteInit': a row with the classic route but
-- no @message-*@ route refuses message init with
-- @CKR_MECHANISM_INVALID@ under full caps, whatever the parameters
-- (the route check precedes parameter and key checks). Without it a
-- classic-only mechanism (HOTP, SSL3-MAC) would initialize a message
-- context that no data call can serve.
checkRoutelessInit :: [MechRow] -> ([String], Int)
checkRoutelessInit mechs = (concat results, length results)
  where
    results =
      [ check row fam
      | row <- mechs, fam <- [minBound .. maxBound]
      , msgFamilyOp fam `elem` mrOps row
      , msgOperation fam `notElem` mrOps row ]
    check row fam =
      let mid = MechanismId (mrId row)
          params = either (const BS.empty) id (paramsFor (mrCodec row) mid)
          tag = T.unpack (mrName row) ++ " " ++ show mid
                ++ " " ++ T.unpack (operationName (msgOperation fam))
          (_, out) = initMessageOperation fam fullEnv emptySessionOps
            fixtureSession (argsFor allOps (msgFamilyOp fam) mid params)
      in ["routeless init: want CKR_MECHANISM_INVALID, got "
          ++ show (ioCode out, ioReasons out) ++ " at " ++ tag
         | ioCode out /= CKR_MECHANISM_INVALID]

caseRoutelessInit :: IO ()
caseRoutelessInit = guarded "routeless-init" $ do
  (parseBad, mechs) <- loadCatalog
  let (mm, n) = checkRoutelessInit mechs
      hotp = [r | r <- mechs, mrId r == 0x291]
  -- Not vacuous: the set is non-empty and includes the HOTP row.
  assertNoMismatches "routeless init"
    (parseBad ++ mm
     ++ ["routeless set is empty: leg is vacuous" | n == 0]
     ++ ["HOTP row missing or not classic-only"
        | not (any (\r -> OpSign `elem` mrOps r
                         && OpMessageSign `notElem` mrOps r) hotp)])

-- | Flag/route correspondence per (row, family): the
-- @CKF_MESSAGE_*@ flag is present iff the @message-*@ route is.
flagFor :: MsgFamily -> Text
flagFor MsgEncrypt = "CKF_MESSAGE_ENCRYPT"
flagFor MsgDecrypt = "CKF_MESSAGE_DECRYPT"
flagFor MsgSign = "CKF_MESSAGE_SIGN"
flagFor MsgVerify = "CKF_MESSAGE_VERIFY"

-- | Withdrawn rows keep their @message-*@ routes but advertise no
-- message flag for the listed families. GMAC (v0.5 ruling 2):
-- @CKM_AES_GMAC@ (@0x108e@), sign families; PKCS#11 v3.2 defines no
-- message-API parameter shape for GMAC. The correspondence leg pins
-- that exact state, flags absent AND routes present, so drift in
-- either direction (flags re-advertised, routes dropped) fails
-- loudly.
withdrawnRows :: [(Word64, [MsgFamily])]
withdrawnRows =
  [ (0x108e, [MsgSign, MsgVerify])
  ]

checkFlags :: [MechRow] -> Map Word64 [Text] -> [String]
checkFlags mechs flagMap =
  coverage ++ concatMap checkOne mechs
  where
    coverage =
      ["flag coverage: want 329 mech rows, got " ++ show (length mechs)
      | length mechs /= 329]
      ++ ["flag coverage: want 329 inc rows, got " ++ show (Map.size flagMap)
         | Map.size flagMap /= 329]
      ++ ["flag coverage: inc ids differ from catalog ids"
         | sort (map mrId mechs) /= sort (Map.keys flagMap)]
    checkOne row = concatMap (checkFam row) [minBound .. maxBound]
    checkFam row fam =
      let flags = fromMaybe [] (Map.lookup (mrId row) flagMap)
          msgOp = msgOperation fam
          tag = T.unpack (mrName row) ++ " " ++ show (MechanismId (mrId row))
          hasFlag = flagFor fam `elem` flags
          hasRoute = msgOp `elem` mrOps row
          withdrawn = maybe False (fam `elem`) (lookup (mrId row) withdrawnRows)
      in case (withdrawn, hasFlag, hasRoute) of
        (True, False, True) -> []
        (True, _, _) ->
          ["withdrawn row must keep its route without its flag: got flag="
           ++ show hasFlag ++ " route=" ++ show hasRoute ++ " at " ++ tag]
        (False, True, False) ->
          ["flag without route: " ++ T.unpack (flagFor fam)
           ++ " at " ++ tag]
        (False, False, True) ->
          ["route without flag: " ++ T.unpack (operationName msgOp)
           ++ " at " ++ tag]
        _ -> []

caseFlags :: IO ()
caseFlags = guarded "flags" $ do
  (parseBad, mechs) <- loadCatalog
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "flag correspondence"
    (parseBad ++ flagBad ++ checkFlags mechs flagMap)

caseMulti :: IO ()
caseMulti = guarded "multi" $ do
  (parseBad, mechs) <- loadCatalog
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "multi-message"
    (parseBad ++ flagBad ++ concatMap (checkMulti flagMap) mechs)

checkMulti :: Map Word64 [Text] -> MechRow -> [String]
checkMulti flagMap row =
  [ "CKF_MULTI_MESSAGE got " ++ show got ++ " want " ++ show want
      ++ " at " ++ T.unpack (mrName row)
  | got /= want ]
  where
    mid = MechanismId (mrId row)
    flags = Map.findWithDefault [] (mrId row) flagMap
    got = "CKF_MULTI_MESSAGE" `elem` flags
    want = or
      [ canBegin fam mid params
      | fam <- [minBound .. maxBound], flagFor fam `elem` flags
      , Right params <- [paramsFor (mrCodec row) mid] ]

-- | A begin that refuses the mechanism itself names it in its code; an
-- AEAD message only misses its IV here.
canBegin :: MsgFamily -> MechanismId -> ByteString -> Bool
canBegin fam mid params =
  let (ops, out) = initMessageOperation fam fullEnv emptySessionOps
        fixtureSession (argsFor allOps (msgFamilyOp fam) mid params)
      (_, _, begun) = planMessageBegin ops fixtureSession fam (MsgBegin mempty mempty)
  in ioCode out == CKR_OK && soCode begun /= CKR_MECHANISM_INVALID

-- | Scratch mutation: flip one route and one flag on an in-memory
-- catalog copy; the rule/flag checks must fail on the mutated copy
-- (the battery proves per run it is not blind; scratch discarded).
caseMutation :: IO ()
caseMutation = guarded "mutation" $ do
  (parseBad, mechs) <- loadCatalog
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "mutation inputs" (parseBad ++ flagBad)
  -- Flip one route where the rule cannot hold (the RSA keypair
  -- generator has no classic cipher route): adding
  -- @message-encrypt@ there must read as unearned.
  case [row | row <- mechs, mrName row == "CKM_RSA_PKCS_KEY_PAIR_GEN"] of
    [] -> assertFailure "mutation: keygen row missing from catalog"
    (keygen : _) -> do
      let mutatedRoutes =
            [ if mrId row == mrId keygen
              then row { mrOps = OpMessageEncrypt : mrOps row }
              else row
            | row <- mechs ]
          routeHits = checkRouteRule mutatedRoutes
      -- Flip one flag where no route exists (same row): a
      -- @CKF_MESSAGE_SIGN@ without its @message-sign@ route must
      -- fail the correspondence check.
          mutatedFlags = Map.insert (mrId keygen) ["CKF_MESSAGE_SIGN"] flagMap
          flagHits = checkFlags mechs mutatedFlags
          -- Flip the withdrawn flag back on: re-advertising
          -- @CKF_MESSAGE_SIGN@ on the GMAC row must fail the pinned
          -- withdrawn-state check.
          gmacFlags = Map.adjust ("CKF_MESSAGE_SIGN" :) 0x108e flagMap
          gmacHits = checkFlags mechs gmacFlags
          -- Detection must name the flipped row: on a failing tree the
          -- re-check also reports the live catalog's own gaps.
          rowHit hits = any ("CKM_RSA_PKCS_KEY_PAIR_GEN" `isInfixOf`) hits
          gmacHit = any ("CKM_AES_GMAC " `isInfixOf`) gmacHits
      assertNoMismatches "mutation detection"
        (["route flip undetected: battery is blind" | not (rowHit routeHits)]
         ++ ["flag flip undetected: battery is blind" | not (rowHit flagHits)]
         ++ ["withdrawn GMAC flag flip undetected: battery is blind" | not gmacHit])

-- ---------------------------------------------------------------------------
-- Recover legs (task-m03): DG3 pair advertisement
-- ---------------------------------------------------------------------------

-- | The DG3 pair: the only rows that carry recover routes.
recoverPair :: [Text]
recoverPair = ["CKM_RSA_X_509", "CKM_RSA_PKCS"]

recoverOps :: [Operation]
recoverOps = [OpSignRecover, OpVerifyRecover]

-- | Recover route/flag pairs.
recoverPairs :: [(Operation, Text)]
recoverPairs =
  [(OpSignRecover, "CKF_SIGN_RECOVER"), (OpVerifyRecover, "CKF_VERIFY_RECOVER")]

-- | The recover route rule per row: the recover routes are present
-- iff the row is one of the DG3 pair.
checkRecoverRule :: [MechRow] -> [String]
checkRecoverRule mechs = presence ++ concatMap checkOne mechs
  where
    names = map mrName mechs
    presence =
      ["DG3 pair row missing from catalog: " ++ T.unpack name
      | name <- recoverPair, name `notElem` names]
    checkOne row = concatMap (checkOp row) recoverOps
    checkOp row op =
      let tag = T.unpack (mrName row) ++ " " ++ show (MechanismId (mrId row))
                ++ " " ++ T.unpack (operationName op)
          want = mrName row `elem` recoverPair
          present = op `elem` mrOps row
      in case (want, present) of
        (True, False) ->
          ["missing " ++ T.unpack (operationName op)
           ++ " route at " ++ tag]
        (False, True) ->
          ["unearned " ++ T.unpack (operationName op)
           ++ " route at " ++ tag]
        _ -> []

caseRecoverRule :: IO ()
caseRecoverRule = guarded "recover-rule" $ do
  (parseBad, mechs) <- loadCatalog
  assertNoMismatches "recover route rule" (parseBad ++ checkRecoverRule mechs)

-- | Every cataloged recover route initializes @CKR_OK@ through the
-- classic funnel under full caps.
checkRecoverInit :: [MechRow] -> [String]
checkRecoverInit mechs = nonempty ++ concatMap checkOne mechs
  where
    pairs = [(row, op) | row <- mechs, op <- recoverOps, op `elem` mrOps row]
    nonempty = ["no recover routes cataloged" | null pairs]
    checkOne row = concatMap (checkOp row) recoverOps
    checkOp row op =
      let mid = MechanismId (mrId row)
          tag = T.unpack (mrName row) ++ " " ++ show mid
                ++ " " ++ T.unpack (operationName op)
      in if op `notElem` mrOps row
         then []
         else case paramsFor (mrCodec row) mid of
           Left err -> ["params: " ++ err ++ " at " ++ tag]
           Right params ->
             let (_, out) = initOperation fullEnv emptySessionOps
                   fixtureSession (argsFor allOps op mid params)
                 want = (CKR_OK, ["initialized " ++ show op])
                 got = (ioCode out, ioReasons out)
             in ["init: want " ++ show want ++ ", got "
                 ++ show got ++ " at " ++ tag
                | got /= want]

caseRecoverInit :: IO ()
caseRecoverInit = guarded "recover-init" $ do
  (parseBad, mechs) <- loadCatalog
  assertNoMismatches "recover route init" (parseBad ++ checkRecoverInit mechs)

-- | Recover flag/route correspondence per row: the
-- @CKF_*_RECOVER@ flag is present iff its recover route is, and
-- the pair rows advertise both flags.
checkRecoverFlags :: [MechRow] -> Map Word64 [Text] -> [String]
checkRecoverFlags mechs flagMap = pairHit ++ concatMap checkOne mechs
  where
    pairHit =
      ["recover flag " ++ T.unpack flag ++ " missing on " ++ T.unpack (mrName row)
      | row <- mechs
      , mrName row `elem` recoverPair
      , (_, flag) <- recoverPairs
      , flag `notElem` fromMaybe [] (Map.lookup (mrId row) flagMap)]
    checkOne row = concatMap (checkPair row) recoverPairs
    checkPair row (op, flag) =
      let flags = fromMaybe [] (Map.lookup (mrId row) flagMap)
          tag = T.unpack (mrName row) ++ " " ++ show (MechanismId (mrId row))
          hasFlag = flag `elem` flags
          hasRoute = op `elem` mrOps row
      in case (hasFlag, hasRoute) of
        (True, False) ->
          ["flag without route: " ++ T.unpack flag
           ++ " at " ++ tag]
        (False, True) ->
          ["route without flag: " ++ T.unpack (operationName op)
           ++ " at " ++ tag]
        _ -> []

caseRecoverFlags :: IO ()
caseRecoverFlags = guarded "recover-flags" $ do
  (parseBad, mechs) <- loadCatalog
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "recover flag correspondence"
    (parseBad ++ flagBad ++ checkRecoverFlags mechs flagMap)

-- | Every non-pair row refuses recover inits with the exact
-- route-miss refusal. Parameters are empty everywhere: the
-- funnel checks the route before parameters, so the route miss
-- wins regardless (a params-dependent refusal would fail here
-- as a funnel-order break).
checkRecoverRefusals :: [MechRow] -> [String]
checkRecoverRefusals mechs = nonempty ++ concatMap checkOne others
  where
    others = [row | row <- mechs, mrName row `notElem` recoverPair]
    nonempty = ["no non-pair rows to refuse" | null others]
    checkOne row = concatMap (checkOp row) recoverOps
    checkOp row op =
      let mid = MechanismId (mrId row)
          tag = T.unpack (mrName row) ++ " " ++ show mid
                ++ " " ++ T.unpack (operationName op)
          (_, out) = initOperation fullEnv emptySessionOps
            fixtureSession (argsFor allOps op mid BS.empty)
          want = (CKR_MECHANISM_INVALID, ["no source-backed route for this operation"])
          got = (ioCode out, ioReasons out)
      in ["refusal: want " ++ show want ++ ", got "
          ++ show got ++ " at " ++ tag
         | got /= want]

caseRecoverRefusals :: IO ()
caseRecoverRefusals = guarded "recover-refusals" $ do
  (parseBad, mechs) <- loadCatalog
  assertNoMismatches "recover refusals" (parseBad ++ checkRecoverRefusals mechs)

-- ---------------------------------------------------------------------------
-- CFB64 kept refusal (DG5 honest close: no provider mode exists)
-- ---------------------------------------------------------------------------

-- | The kept CFB64 id (@CKM_AES_CFB64@).
cfb64KeptId :: Word64
cfb64KeptId = 0x2105

-- | Load the canonical projection's @inv|@ lines. Parse failures
-- are returned as mismatches (a malformed projection fails
-- loudly, never silently skips rows).
loadInvLines :: IO ([String], [Text])
loadInvLines = do
  root <- packageRoot
  content <- TIO.readFile (root </> "spec/mechanisms-canonical.txt")
  let ls = T.lines (T.strip content)
      hdrBad = ["bad projection header" | take 1 ls /= ["schema 1"]]
      invLines = [l | l <- drop 1 ls, "inv|" `T.isPrefixOf` l]
      lineBad = ["bad inv line: " ++ T.unpack l
                | l <- invLines
                , case T.splitOn "|" l of
                    ["inv", wid, _name, _aliases, st] ->
                      parseHex wid == Nothing || st /= "catalog-only"
                    _ -> True]
  pure (hdrBad ++ lineBad, invLines)

-- | The CFB64 row stays refused: its @inv|@ line is present, no
-- @mech|@ row advertises the id, the registry carries no behavior
-- routes and no flags for it, and classic encrypt/decrypt inits
-- refuse @(CKR_MECHANISM_INVALID, "unknown mechanism")@ under
-- full caps.
checkCfb64Kept :: [MechRow] -> [Text] -> Map Word64 [Text] -> [String]
checkCfb64Kept mechs invLines flagMap =
  invHit ++ mechMiss ++ routeMiss ++ flagMiss ++ initMiss
  where
    mid = MechanismId cfb64KeptId
    tag = "CKM_AES_CFB64 " ++ show mid
    wantInv = "inv|0x00002105|CKM_AES_CFB64||catalog-only"
    invHit =
      ["CFB64 inv row missing: want " ++ T.unpack wantInv
      | wantInv `notElem` invLines]
    mechMiss =
      ["CFB64 id advertised as mech| at " ++ tag
      | any ((== cfb64KeptId) . mrId) mechs]
    routeMiss =
      ["CFB64 id carries behavior routes at " ++ tag
      | mid `elem` map fst (behaviorRoutes curatedRegistry)]
    flagMiss =
      ["CFB64 id carries flags " ++ show flags ++ " at " ++ tag
      | flags <- [fromMaybe [] (Map.lookup cfb64KeptId flagMap)]
      , not (null flags)]
    initMiss = concatMap checkOp [OpEncrypt, OpDecrypt]
    checkOp op =
      let (_, out) = initOperation fullEnv emptySessionOps
            fixtureSession (argsFor allOps op mid BS.empty)
          want = (CKR_MECHANISM_INVALID, ["unknown mechanism"])
          got = (ioCode out, ioReasons out)
      in ["refusal: want " ++ show want ++ ", got "
          ++ show got ++ " at " ++ tag
          ++ " " ++ T.unpack (operationName op)
         | got /= want]

caseCfb64Kept :: IO ()
caseCfb64Kept = guarded "cfb64-kept" $ do
  (parseBad, mechs) <- loadCatalog
  (invBad, invLines) <- loadInvLines
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "cfb64 kept refusal"
    (parseBad ++ invBad ++ flagBad ++ checkCfb64Kept mechs invLines flagMap)

-- ---------------------------------------------------------------------------
-- DG6 closed set (stance register: header-absent pinned ids refuse)
-- ---------------------------------------------------------------------------

-- | The DG6 pinned ids: oracle-pinned @0x403B@
-- (external-mu), oracle-local @0x418@/@0x419@ (SHAKE XOF), oracle
-- vendor @0x80000100@ (GCM-SIV). An explicit fixed set: the check
-- pins its length, so a dropped or added id fails loudly instead of
-- silently changing coverage.
dg6PinnedIds :: [(Text, Word64)]
dg6PinnedIds =
  [ ("CKM_ML_DSA_EXTERNAL_MU_GEN", 0x403B)
  , ("CKM_SHAKE_128", 0x418)
  , ("CKM_SHAKE_256", 0x419)
  , ("CKM_AES_GCM_SIV", 0x80000100)
  ]

-- | Every pinned id refuses: no @mech|@ row advertises it, the
-- registry carries no behavior routes and no flags for it, and
-- classic encrypt/decrypt inits refuse @(CKR_MECHANISM_INVALID,
-- "unknown mechanism")@ under full caps.
checkDg6ClosedSet :: [MechRow] -> Map Word64 [Text] -> [String]
checkDg6ClosedSet mechs flagMap =
  closedHit ++ dupHit ++ concatMap checkOne dg6PinnedIds
  where
    closedHit =
      ["DG6 closed set: want 4 pinned ids, got " ++ show (length dg6PinnedIds)
      | length dg6PinnedIds /= 4]
    dupHit =
      ["DG6 closed set: pinned ids are not unique: " ++ show (map snd dg6PinnedIds)
      | length (nub (map snd dg6PinnedIds)) /= length dg6PinnedIds]
    checkOne (name, wid) =
      mechMiss ++ routeMiss ++ flagMiss ++ initMiss
      where
        mid = MechanismId wid
        tag = T.unpack name ++ " " ++ show mid
        mechMiss =
          ["DG6 id advertised as mech| at " ++ tag
          | any ((== wid) . mrId) mechs]
        routeMiss =
          ["DG6 id carries behavior routes at " ++ tag
          | mid `elem` map fst (behaviorRoutes curatedRegistry)]
        flagMiss =
          ["DG6 id carries flags " ++ show flags ++ " at " ++ tag
          | flags <- [fromMaybe [] (Map.lookup wid flagMap)]
          , not (null flags)]
        initMiss = concatMap checkOp [OpEncrypt, OpDecrypt]
        checkOp op =
          let (_, out) = initOperation fullEnv emptySessionOps
                fixtureSession (argsFor allOps op mid BS.empty)
              want = (CKR_MECHANISM_INVALID, ["unknown mechanism"])
              got = (ioCode out, ioReasons out)
          in ["refusal: want " ++ show want ++ ", got "
              ++ show got ++ " at " ++ tag
              ++ " " ++ T.unpack (operationName op)
             | got /= want]

caseDg6ClosedSet :: IO ()
caseDg6ClosedSet = guarded "dg6-closed-set" $ do
  (parseBad, mechs) <- loadCatalog
  (flagBad, flagMap, _) <- loadFlags
  assertNoMismatches "dg6 closed set"
    (parseBad ++ flagBad ++ checkDg6ClosedSet mechs flagMap)
