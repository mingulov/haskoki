-- | Shared RSA component-import battery.
--
-- The fixed 2048-bit RSA key (modulus, exponents, CRT factors) that
-- the certificate engine cases and the model key-import cases both
-- build templates from. One definition keeps the two suites from
-- drifting apart; the engine side imports it, and the model side
-- adopts it once its local copy is removed.
module CertImportBattery
  ( rsaN
  , rsaE
  , rsaD
  , rsaP
  , rsaQ
  , rsaDp
  , rsaDq
  , rsaQinv
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import HexBytes (hex)

rsaN :: ByteString
rsaN = hex $ concat
    [ "bf249542389ea0de381c11c04c7777e6c56106165ec581cc378e6f9022cd2b4f"
    , "efd66e575e7043004afef1e4916177cea097cef02d4f09de587d869840cd75ec"
    , "a6adb70c19824f9a8a573c9ac337876cd2c490e6c5d69a686386009d54d13f1b"
    , "1be0a71055f23717d81bdc060c29d0ec7a6d8280a677ab92d65c9b64981300e4"
    , "a4eb60e4180189362c964ba3d55ca2db2d2998331ea0e87ab44d577fe8533717"
    , "9f02cf8d71404b4f8bd99e4e3e636c45ceea91e7660165f35451ee15fd44b42a"
    , "5eee7552aaccc25737be7f3d43542a43cc46b39fb127608c5a055327d339855e"
    , "838995295160067a417cc8c3095ee012bf078da33c71becae36b9805c174f357"
    ]

rsaE :: ByteString
rsaE = hex $ concat
    [ "010001"
    ]

rsaD :: ByteString
rsaD = hex $ concat
    [ "02147aaaa8fabcedbe219165e22478ac626079befb92b2fa0f1960886a8088b9"
    , "f5765966b4fde16a1ae6d1a8b6eb9f1b4e0468e43f31f97daf167fef9f363d29"
    , "7144e4558adf855092b47bfc83d1a7b51cf40ba449e9d9c34cb5f4181788b162"
    , "f0f78db4854d934b91f6a25079ddbdf5722847ea70cff8e62a540152e3bec287"
    , "3598079bf1965083cca686d500ab2867c43db553dd2894a3014fa30814f58966"
    , "b7f91e71b9c6928f41d22587daa3a939b409b9aeac3765404b0b3a890000c2e3"
    , "480d90950529f73df1340f69cc8be3c69def997524a3883cc618f51a81130842"
    , "f094b95699d093acb3e8c59a9a65b968101f6220638265e398f8f65ba6363ca5"
    ]

rsaP :: ByteString
rsaP = hex $ concat
    [ "f38edb79d7c425b930bee769f17aa3cc565f6e0a72b7fd0c734a0257960213f5"
    , "c5c5d16887e80d0d8c9136daa855e26e38319f7cd5f454b875e9eff1c9a6dc88"
    , "753a65d825d079d1fd9b8d1843e250793279877e1db7bd932b09473a1973ce71"
    , "0f5179baf192a17052a66c5247205bdad49fb48938b6590d5f2154820337498b"
    ]

rsaQ :: ByteString
rsaQ = hex $ concat
    [ "c8e8439d64764eaff4f6bf45bc56df3280d3c5aeedae00f0099f3d169db75f3a"
    , "0105900eef944f120f0d49d63d623e07b6feafa043914bf8e4ae243a9f82b853"
    , "dc1e347b262a250423d1f53f097cdce6677813a277f8eca15b5a61acb08bbdc2"
    , "042a0457492f09488ab22936aa8e098798484a230f3c4d27294589d4c8a1bee5"
    ]

rsaDp :: ByteString
rsaDp = hex $ concat
    [ "17e28b9d804e6910a73a21819f3fd2ae684e05819acc76517140f1c7db1b2b0f"
    , "f02c3d240e27f097c2903f1be4643fc765556079a295ca7528831f97cb99c488"
    , "d14e3fcc99b0bf319bb85476ebb95700fbb5355765dcae07afb1c23d6d5f9100"
    , "3f6b530fc53f06fbf7ef0032756d33f4dae32a96466c83812f321a9281743b8f"
    ]

rsaDq :: ByteString
rsaDq = hex $ concat
    [ "80b900096a02bb2bd5e1fa6f2ddae32ab28bfd0eb54e555f766ac673251e062f"
    , "5dd43896b93de6e3852d586fa1e8be21a747cb32fdd7ac3b8e195d310a5e70c7"
    , "9a32e8213734ad7ed78c807ba112955e325127136396e3d606780438e6ecc1e9"
    , "fb4d0876fc76dc95d3f78e9c6dee8f80873b59f4d8a02436c124c2c8c8bb8959"
    ]

rsaQinv :: ByteString
rsaQinv = hex $ concat
    [ "3cefd2574cbb2056d55f71c3fe82090a9797c6c038d1ef045e0373081801f4e4"
    , "68f7822b9580bcd21aac3c601a330ca745978cd01761cbccf29201086defab1f"
    , "08ec5024b60b79ed839dbf43c9c35a07da5cf8163fc4c57a1e06b20378077dab"
    , "fb54e39d56bf2a4d478187829ec00236001f1503a903482246a21aac1c04ae4f"
    ]
