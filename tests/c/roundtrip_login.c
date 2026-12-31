/* roundtrip_login.c: session login/logout legs (split of consumer_roundtrip.c, verbatim;
 * the driver calls roundtrip_login_legs() in the original position).
 */
#define _POSIX_C_SOURCE 200809L

#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType(*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType(*name)
/* NULL_PTR comes from the vendored PD header (always defined). */
#include "pkcs11.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "prelude.h"
#include "roundtrip.h"

void roundtrip_login_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  int isProxy = fx->isProxy;
  CK_RV rv;
  /* ---- login/logout are real ---- */
  {
    CK_SESSION_INFO sinfo;
    CK_TOKEN_INFO tinf;
    CK_SLOT_ID here = 0;
    {
      CK_SLOT_ID psl[8];
      CK_ULONG pn = 8;
      if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
        here = psl[0];
      }
    }
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_PUBLIC_SESSION,
           "pre-login state public");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "user login ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_USER_FUNCTIONS,
           "post-login state user");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_ALREADY_LOGGED_IN, "double login refused");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_PUBLIC_SESSION,
           "post-logout state public");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_USER_NOT_LOGGED_IN, "logout without login refused");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "9999", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "wrong PIN incorrect");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_USER_PIN_COUNT_LOW) != 0 &&
               (tinf.flags & CKF_USER_PIN_FINAL_TRY) == 0,
           "one miss shows count-low");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "correct PIN after a miss");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_USER_PIN_COUNT_LOW) == 0,
           "success clears count-low");
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout before visibility flip");
    {
      CK_OBJECT_CLASS klass = CKO_DATA;
      CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
      CK_OBJECT_HANDLE priv = 0;
      CK_BYTE buf[64];
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s3-priv", 7 },
      };
      CK_ATTRIBUTE ttmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &yes, sizeof(yes) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s3-priv-tok", 11 },
      };
      CK_OBJECT_HANDLE tpriv = 0;
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login for visibility flip");
      rv = f->C_CreateObject(sess, ptmpl, 4, &priv);
      CHECKC(rv == CKR_OK && priv != 0, "private created while logged in");
      if (!isProxy) {
        rv = f->C_CreateObject(sess, ttmpl, 4, &tpriv);
        CHECKC(rv == CKR_OK && tpriv != 0,
               "private token created while logged in");
      }
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 memcmp(buf, "s3-priv", 7) == 0,
             "private readable while logged in");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout hides private");
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "private hidden on logout");
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "re-login after visibility flip");
      rv = f->C_GetAttributeValue(sess, priv, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
             "logout-killed handle stays dead after re-login");
      if (!isProxy) {
        {
          /* Session-destruction leg: logout destroys private
           * SESSION objects slot-wide, so the session label
           * re-finds nothing. */
          CK_OBJECT_HANDLE fresh[4];
          CK_ULONG nfresh = 4;
          CK_ATTRIBUTE match[] = { { CKA_LABEL, "s3-priv", 7 } };
          rv = f->C_FindObjectsInit(sess, match, 1);
          CHECKC(rv == CKR_OK, "re-find init after re-login");
          rv = f->C_FindObjects(sess, fresh, 4, &nfresh);
          CHECKC(rv == CKR_OK && nfresh == 0,
                 "session object destroyed on logout");
          rv = f->C_FindObjectsFinal(sess);
          CHECKC(rv == CKR_OK, "re-find final");
        }
        g[0].ulValueLen = sizeof(buf);
        rv = f->C_GetAttributeValue(sess, tpriv, g, 1);
        CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
               "token pre-logout binding died");
        {
          /* Token-lifetime leg: the private TOKEN object
           * survives logout; only its pre-logout binding died,
           * so it re-finds for a fresh handle. */
          CK_OBJECT_HANDLE tfresh[4];
          CK_ULONG ntfresh = 4;
          CK_ATTRIBUTE tmatch[] = { { CKA_LABEL, "s3-priv-tok", 11 } };
          rv = f->C_FindObjectsInit(sess, tmatch, 1);
          CHECKC(rv == CKR_OK, "token re-find init after re-login");
          rv = f->C_FindObjects(sess, tfresh, 4, &ntfresh);
          CHECKC(rv == CKR_OK && ntfresh == 1, "token re-find yields one");
          rv = f->C_FindObjectsFinal(sess);
          CHECKC(rv == CKR_OK, "token re-find final");
          tpriv = tfresh[0];
        }
        g[0].ulValueLen = sizeof(buf);
        rv = f->C_GetAttributeValue(sess, tpriv, g, 1);
        CHECKC(rv == CKR_OK && g[0].ulValueLen == 11 &&
                   memcmp(buf, "s3-priv-tok", 11) == 0,
               "token private readable again");
        rv = f->C_DestroyObject(sess, tpriv);
        CHECKC(rv == CKR_OK, "token private destroyed while logged in");
      } else {
        /* DIRECT-ONLY: the re-find tail pins haskoki logout
         * semantics (private session objects are destroyed
         * while token objects survive); proxied skips loud via
         * a diff-excluded topology notice (upstream
         * mingulov/pkcs11-proxy-ng#35 keeps proxied re-find
         * behavior version-dependent). The session stays
         * USER-logged-in for the assertions below. */
        printf("topology: DIRECT-ONLY visibility-flip tail (logout destruction semantics)\n");
      }
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout after visibility flip");
    }
    if (!isProxy) {
      /* Find-result retirement: a logout retires every find
       * cursor on the slot, so a sibling session's cached
       * handles never serve past the transition. */
      CK_SESSION_HANDLE vsess = 0;
      CK_OBJECT_CLASS ccls = CKO_DATA;
      CK_BBOOL cyes = CK_TRUE, cno = CK_FALSE;
      CK_OBJECT_HANDLE cobj = 0, got[4];
      CK_ULONG ngot = 4;
      CK_ATTRIBUTE ctmpl[] = {
        { CKA_CLASS, &ccls, sizeof(ccls) },
        { CKA_TOKEN, &cno, sizeof(cno) },
        { CKA_PRIVATE, &cyes, sizeof(cyes) },
        { CKA_LABEL, "cursor-pin", 10 },
      };
      CK_ATTRIBUTE cmatch[] = { { CKA_LABEL, "cursor-pin", 10 } };
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login for cursor retirement");
      rv = f->C_CreateObject(sess, ctmpl, 4, &cobj);
      CHECKC(rv == CKR_OK && cobj != 0, "cursor pin object created");
      rv = f->C_OpenSession(here, CKF_RW_SESSION | CKF_SERIAL_SESSION,
                            NULL_PTR, NULL_PTR, &vsess);
      CHECKC(rv == CKR_OK && vsess != 0, "sibling session for cursor check");
      rv = f->C_FindObjectsInit(sess, cmatch, 1);
      CHECKC(rv == CKR_OK, "caller find init before logout");
      rv = f->C_FindObjectsInit(vsess, cmatch, 1);
      CHECKC(rv == CKR_OK, "sibling find init before logout");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout retires slot cursors");
      ngot = 4;
      rv = f->C_FindObjects(sess, got, 4, &ngot);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "caller cursor retired on logout");
      ngot = 4;
      rv = f->C_FindObjects(vsess, got, 4, &ngot);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "sibling cursor retired on logout");
      rv = f->C_CloseSession(vsess);
      CHECKC(rv == CKR_OK, "sibling session closed");
    } else {
      printf("topology: DIRECT-ONLY cursor-retirement leg (sibling find cursors)\n");
    }
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
    CHECKC(rv == CKR_OK, "SO login ok");
    rv = f->C_GetSessionInfo(sess, &sinfo);
    CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_SO_FUNCTIONS,
           "SO session state");
    {
      CK_SESSION_HANDLE rosess = 0;
      rv = f->C_OpenSession(here, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      CHECKC(rv == CKR_SESSION_READ_WRITE_SO_EXISTS, "RO session refused while the SO is logged in");
    }
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "SO logout ok");
    {
      CK_SESSION_HANDLE rosess = 0;
      rv = f->C_OpenSession(here, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      CHECKC(rv == CKR_OK && rosess != 0, "RO session for SO refusal");
      rv = f->C_Login(rosess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
      CHECKC(rv == CKR_SESSION_READ_ONLY_EXISTS, "SO on RO refused");
      rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
      CHECKC(rv == CKR_SESSION_READ_ONLY_EXISTS, "SO with RO open refused");
      rv = f->C_CloseSession(rosess);
      CHECKC(rv == CKR_OK, "RO session closed");
    }
    rv = f->C_Login(sess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_NOT_LOGGED_IN, "context login needs a user login");
    rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OK, "user login for context re-auth");
    rv = f->C_Login(sess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
           "context re-auth needs an active op");
    {
      /* Context grants bind by uniqueness: a merely active plain
       * digest no longer qualifies - the scratch session must
       * hold exactly one pending always-authenticate operation.
       * The op and the re-auth live on the scratch session so
       * the main session stays clean; closing the scratch
       * session drops them. */
      CK_SESSION_HANDLE csess = 0;
      CK_MECHANISM dmech = { CKM_SHA256, NULL_PTR, 0 };
      CK_MECHANISM hmech = { CKM_SHA256_HMAC, NULL_PTR, 0 };
      CK_OBJECT_CLASS scls = CKO_SECRET_KEY;
      CK_KEY_TYPE gkt = CKK_GENERIC_SECRET;
      CK_BBOOL bTrue = CK_TRUE, bFalse = CK_FALSE;
      CK_BYTE kval[32];
      CK_OBJECT_HANDLE akey = 0;
      CK_ATTRIBUTE atmpl[] = {
        { CKA_CLASS, &scls, sizeof(scls) },
        { CKA_KEY_TYPE, &gkt, sizeof(gkt) },
        { CKA_VALUE, kval, sizeof(kval) },
        { CKA_TOKEN, &bFalse, sizeof(bFalse) },
        { CKA_PRIVATE, &bTrue, sizeof(bTrue) },
        { CKA_SIGN, &bTrue, sizeof(bTrue) },
        { CKA_ALWAYS_AUTHENTICATE, &bTrue, sizeof(bTrue) },
      };
      memset(kval, 0x6B, sizeof(kval));
      rv = f->C_OpenSession(here, CKF_RW_SESSION | CKF_SERIAL_SESSION,
                            NULL_PTR, NULL_PTR, &csess);
      CHECKC(rv == CKR_OK && csess != 0, "scratch session for re-auth");
      rv = f->C_DigestInit(csess, &dmech);
      CHECKC(rv == CKR_OK, "digest init for context re-auth");
      rv = f->C_Login(csess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "plain digest does not grant context");
      rv = f->C_CreateObject(csess, atmpl, 7, &akey);
      CHECKC(rv == CKR_OK && akey != 0, "always-auth key mints");
      rv = f->C_SignInit(csess, &hmech, akey);
      CHECKC(rv == CKR_OK, "marked sign init for context re-auth");
      rv = f->C_Login(csess, CKU_CONTEXT_SPECIFIC, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "context re-auth ok");
      rv = f->C_GetSessionInfo(csess, &sinfo);
      CHECKC(rv == CKR_OK && sinfo.state == CKS_RW_USER_FUNCTIONS,
             "context session shows user functions");
      rv = f->C_CloseSession(csess);
      CHECKC(rv == CKR_OK, "scratch session closed");
    }
    rv = f->C_Logout(sess);
    CHECKC(rv == CKR_OK, "logout after context ok");
    rv = f->C_Login(sess, 99, (CK_UTF8CHAR_PTR) "1234", 4);
    CHECKC(rv == CKR_USER_TYPE_INVALID, "bogus user type invalid");
    rv = f->C_Login(sess, CKU_USER, NULL_PTR, 0);
    CHECKC(rv == CKR_PIN_INCORRECT, "empty PIN incorrect");
    /* SO lockout last: three misses lock the role (user flows
     * elsewhere in this run are unaffected). */
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad1", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "SO miss one");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad2", 4);
    CHECKC(rv == CKR_PIN_INCORRECT, "SO miss two");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "bad3", 4);
    CHECKC(rv == CKR_PIN_LOCKED, "SO miss three locks");
    rv = f->C_Login(sess, CKU_SO, (CK_UTF8CHAR_PTR) "5678", 4);
    CHECKC(rv == CKR_PIN_LOCKED, "locked SO stays locked");
    rv = f->C_GetTokenInfo(here, &tinf);
    CHECKC(rv == CKR_OK && (tinf.flags & CKF_SO_PIN_LOCKED) != 0,
           "token shows SO locked");
  }
}
