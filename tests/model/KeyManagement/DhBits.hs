{- | CKA_VALUE_BITS in the private template of
CKM_DH_PKCS_KEY_PAIR_GEN (PKCS#11 v3.2 6.4.8), against the real
backend.
-}
{-# LANGUAGE OverloadedStrings #-}
module KeyManagement.DhBits
  ( caseDhValueBits
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Foldable (for_)
import Test.Tasty.HUnit (assertEqual, assertFailure)

import Haskoki.Attribute (AttributeType (..), AttributeValue (..))
import Haskoki.Object (planCreateObject, planGetAttributes, planFindObjects, planSetAttributes)
import Haskoki.Operation.KeyManagement
import Haskoki.Outcome
  ( NativeOutput (..)
  , PlanResult (..)
  , PreparedCommit (..)
  , Rejection (..)
  )
import Haskoki.Rules (defaultRules)
import Haskoki.Transition (publishDelta)
import Haskoki.Types (ReturnCode (..))

import KeyManagement.Fixtures

-- | The 2048-bit group of RFC 3526, a named group to OpenSSL.
prime :: ByteString
prime = hexBytes (concat
  [ "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
  , "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
  , "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
  , "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
  , "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
  , "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
  , "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
  , "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF" ])

hexBytes :: String -> ByteString
hexBytes = BS.pack . go
  where
    go (a : b : rest) = fromIntegral (nib a * 16 + nib b) : go rest
    go _ = []
    nib c = length (takeWhile (/= c) "0123456789ABCDEF")

toInt :: ByteString -> Integer
toInt = BS.foldl' (\a b -> a * 256 + toInteger b) 0

bitLength :: Integer -> Int
bitLength = length . takeWhile (> 0) . iterate (`div` 2)

powMod :: Integer -> Integer -> Integer -> Integer
powMod b e m
  | e == 0 = 1
  | otherwise =
      let h = powMod (b * b `mod` m) (e `div` 2) m
      in if odd e then b * h `mod` m else h

caseDhValueBits :: IO ()
caseDhValueBits = withRealEnv $ \env -> do
  m0 <- seedModel >>= loginUser
  st <- getSession m0
  let pub = [ (AttrClass, ValULong ckoPublicKey), (AttrKeyType, ValULong ckkDh)
            , (AttrToken, ValBool False), (AttrPrime, ValBytes prime)
            , (AttrBase, ValBytes (BS.singleton 2)) ]
      priv = [ (AttrClass, ValULong ckoPrivateKey), (AttrKeyType, ValULong ckkDh)
             , (AttrToken, ValBool False), (AttrPrivate, ValBool False)
             , (AttrSensitive, ValBool False), (AttrExtractable, ValBool True) ]
      plan p s = planGenerateKeyPair defaultRules m0 st dhKeyPairGenMech p s
      refused label code p s = case plan p s of
        KeyDenied (KeyDeny c _) -> assertEqual label code c
        other -> assertFailure (label ++ ": " ++ show other)
      bitsT n = [(AttrValueBits, ValULong n)]
  for_ [Nothing, Just 2, Just 160, Just 224, Just 256, Just 2047] $ \want -> do
    let label = show want
    case plan pub (priv ++ maybe [] bitsT want) of
      KeyEffect pw fx -> do
        res <- answerReal env m0 fx
        c <- finishCommit m0 st pw res 2
        pubH <- handleOf (pcOutputs c !! 0)
        privH <- handleOf (pcOutputs c !! 1)
        m1 <- expectRight (publishDelta m0 (pcDelta c))
        let get h a = case planGetAttributes m1 st h [a] of
              Immediate cm | [NativeOutput _ bs] <- pcOutputs cm -> pure bs
              other -> assertFailure (label ++ " read: " ++ show other) >> undefined
        x <- toInt <$> get privH AttrValue
        y <- toInt <$> get pubH AttrValue
        bits <- toInt <$> get privH AttrValueBits
        assertEqual (label ++ " public value") (powMod 2 x (toInt prime)) y
        assertEqual (label ++ " CKA_VALUE_BITS") (toInteger (bitLength x)) bits
        for_ want $ \n -> assertEqual (label ++ " bits") (fromIntegral n) (bitLength x)
        case planFindObjects defaultRules m1 st [(AttrValueBits, ValULong (fromIntegral bits))] of
          Immediate cm -> assertEqual (label ++ " found") 1 (length (pcOutputs cm))
          other -> assertFailure (label ++ " find: " ++ show other)
        case planSetAttributes m1 st privH (bitsT 100) of
          Reject r -> assertEqual (label ++ " set") CKR_ATTRIBUTE_READ_ONLY (rejCode r)
          other -> assertFailure (label ++ " set: " ++ show other)
      other -> assertFailure (label ++ " plan: " ++ show other)
  for_ [0, 2048, 4096] $ \n ->
    refused ("out of range " ++ show n) CKR_ATTRIBUTE_VALUE_INVALID pub (priv ++ bitsT n)
  refused "public template" CKR_TEMPLATE_INCONSISTENT (pub ++ bitsT 224) priv
  case planCreateObject m0 st (priv ++ bitsT 224) of
    Reject r -> assertEqual "create" CKR_TEMPLATE_INCONSISTENT (rejCode r)
    other -> assertFailure ("create: " ++ show other)
