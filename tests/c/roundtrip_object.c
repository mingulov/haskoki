/* roundtrip_object.c: object create/get/copy/find/destroy legs (split of consumer_roundtrip.c, verbatim;
 * the driver calls roundtrip_objects_legs()/roundtrip_objects_close_legs() in the original position (the import/keymat legs run between the two calls)).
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

/* Handles shared by the core and close legs (one block in the
 * driver before the split). */
static CK_OBJECT_HANDLE dataObj, copyObj, privObj;

void roundtrip_objects_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
  /* ---- objects are real: create/get/copy/find/destroy ---- */
  {
    CK_OBJECT_CLASS klass = CKO_DATA;
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    dataObj = 0; copyObj = 0; privObj = 0;
    CK_ATTRIBUTE tmpl[] = {
      { CKA_CLASS, &klass, sizeof(klass) },
      { CKA_TOKEN, &no, sizeof(no) },
      { CKA_PRIVATE, &no, sizeof(no) },
      { CKA_LABEL, "s2-data", 7 },
      { CKA_VALUE, "payload-1", 9 },
    };
    rv = f->C_CreateObject(sess, tmpl, 5, &dataObj);
    CHECKC(rv == CKR_OK && dataObj != 0, "CreateObject data ok");
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = {
        { CKA_LABEL, NULL_PTR, 0 },
        { CKA_VALUE, buf, sizeof(buf) },
      };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 2);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 g[1].ulValueLen == 9 && memcmp(buf, "payload-1", 9) == 0,
             "GetAttributeValue reads label+value");
      g[1].pValue = buf;
      g[1].ulValueLen = 4;
      rv = f->C_GetAttributeValue(sess, dataObj, &g[1], 1);
      CHECKC(rv == CKR_BUFFER_TOO_SMALL &&
                 g[1].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "short value buffer reports the unavailable sentinel");
    }
    {
      CK_ULONG bits = 0;
      CK_ATTRIBUTE g[] = { { CKA_MODULUS_BITS, &bits, sizeof(bits) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 g[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "missing attr type invalid, len -1");
    }
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { 0xFFFFFFFEUL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      /* v0.2.0: the shim forwards unknown attr ids instead of
       * refusing them itself (a48b60b: ARGS_BAD, length kept);
       * proxied now reports ATTR_TYPE_INVALID + len -1 exactly
       * like direct (R5 rv evidence). */
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID &&
                 g[0].ulValueLen == CK_UNAVAILABLE_INFORMATION,
             "unknown attr id invalid, len -1");
    }
    {
      CK_ATTRIBUTE ctmpl[] = { { CKA_LABEL, "s2-copy", 7 } };
      rv = f->C_CopyObject(sess, dataObj, ctmpl, 1, &copyObj);
      CHECKC(rv == CKR_OK && copyObj != 0 && copyObj != dataObj,
             "CopyObject ok, distinct handle");
    }
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, copyObj, g, 1);
      CHECKC(rv == CKR_OK && g[0].ulValueLen == 7 &&
                 memcmp(buf, "s2-copy", 7) == 0,
             "copy carries the new label");
    }
    {
      CK_ATTRIBUTE ptmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &no, sizeof(no) },
        { CKA_PRIVATE, &yes, sizeof(yes) },
        { CKA_LABEL, "s2-priv", 7 },
      };
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_CreateObject(sess, ptmpl, 4, &privObj);
      CHECKC(rv == CKR_USER_NOT_LOGGED_IN,
             "private create refused while logged out");
      rv = f->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR) "1234", 4);
      CHECKC(rv == CKR_OK, "login mints private");
      rv = f->C_CreateObject(sess, ptmpl, 4, &privObj);
      CHECKC(rv == CKR_OK && privObj != 0, "private object created");
      rv = f->C_Logout(sess);
      CHECKC(rv == CKR_OK, "logout after private create");
      rv = f->C_GetAttributeValue(sess, privObj, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
             "private object unaddressable while logged out");
    }
    {
      CK_OBJECT_HANDLE found[8];
      CK_ULONG nfound = 0;
      CK_ATTRIBUTE match[] = { { CKA_LABEL, "s2-data", 7 } };
      rv = f->C_FindObjectsInit(sess, match, 1);
      CHECKC(rv == CKR_OK, "FindObjectsInit label ok");
      rv = f->C_FindObjectsInit(sess, match, 1);
      CHECKC(rv == CKR_OPERATION_ACTIVE, "double find-init active");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 1 && found[0] == dataObj,
             "find by label yields the object");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 0, "find cursor exhausts");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OK, "FindObjectsFinal ok");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "double find-final uninitialized");
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OPERATION_NOT_INITIALIZED,
             "find without init uninitialized");
    }
    {
      CK_OBJECT_HANDLE found[8];
      CK_ULONG nfound = 2;
      int sawData = 0, sawCopy = 0;
      CK_ULONG i = 0;
      rv = f->C_FindObjectsInit(sess, NULL_PTR, 0);
      CHECKC(rv == CKR_OK, "match-all find-init ok");
      rv = f->C_FindObjects(sess, found, 2, &nfound);
      CHECKC(rv == CKR_OK && nfound == 2, "match-all page one has two");
      for (i = 0; i < nfound; i++) {
        if (found[i] == dataObj) {
          sawData = 1;
        }
        if (found[i] == copyObj) {
          sawCopy = 1;
        }
      }
      nfound = 8;
      rv = f->C_FindObjects(sess, found, 8, &nfound);
      CHECKC(rv == CKR_OK && nfound == 4,
             "match-all page two has the profile objects");
      CHECKC(sawData && sawCopy, "match-all sees data+copy, not private");
      rv = f->C_FindObjectsFinal(sess);
      CHECKC(rv == CKR_OK, "match-all final ok");
    }
    {
      CK_OBJECT_HANDLE bad = 0;
      CK_ATTRIBUTE btmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { 0xFFFFFFFEUL, "x", 1 },
      };
      rv = f->C_CreateObject(sess, btmpl, 2, &bad);
      CHECKC(rv == CKR_ATTRIBUTE_TYPE_INVALID,
             "unknown template attr rejected");
    }
    {
      CK_OBJECT_HANDLE bad = 0;
      CK_ULONG wide = 1;
      CK_ATTRIBUTE btmpl[] = {
        { CKA_CLASS, &klass, sizeof(klass) },
        { CKA_TOKEN, &wide, sizeof(wide) },
      };
      rv = f->C_CreateObject(sess, btmpl, 2, &bad);
      CHECKC(rv == CKR_ATTRIBUTE_VALUE_INVALID, "misshapen value rejected");
    }
    {
      CK_SESSION_HANDLE rosess = 0;
      CK_OBJECT_HANDLE bad = 0;
      rv = f->C_OpenSession(0, CKF_SERIAL_SESSION, NULL_PTR, NULL_PTR,
                            &rosess);
      if (rv == CKR_SLOT_ID_INVALID) {
        CK_SLOT_ID psl[8];
        CK_ULONG pn = 8;
        if (f->C_GetSlotList(0, psl, &pn) == CKR_OK && pn >= 1) {
          rv = f->C_OpenSession(psl[0], CKF_SERIAL_SESSION, NULL_PTR,
                                NULL_PTR, &rosess);
        }
      }
      CHECKC(rv == CKR_OK && rosess != 0, "RO session for owner-dimension check");
      rv = f->C_CreateObject(rosess, tmpl, 5, &bad);
      CHECKC(rv == CKR_OK && bad != 0, "RO session-object create admitted");
      {
        CK_BBOOL yes = CK_TRUE;
        CK_ATTRIBUTE ttmpl[] = {
          { CKA_CLASS, &klass, sizeof(klass) },
          { CKA_TOKEN, &yes, sizeof(yes) },
          { CKA_PRIVATE, &no, sizeof(no) },
          { CKA_LABEL, "ro-tok", 6 },
          { CKA_VALUE, "payload-1", 9 },
        };
        CK_OBJECT_HANDLE tbad = 0;
        rv = f->C_CreateObject(rosess, ttmpl, 5, &tbad);
        CHECKC(rv == CKR_SESSION_READ_ONLY, "RO token-object create refused");
      }
      rv = f->C_CloseSession(rosess);
      CHECKC(rv == CKR_OK, "RO session closed");
    }
  }
}

void roundtrip_objects_close_legs(struct rt_fixture *fx, CK_SESSION_HANDLE sess) {
  CK_FUNCTION_LIST_PTR f = fx->f;
  CK_RV rv;
    rv = f->C_DestroyObject(sess, dataObj);
    CHECKC(rv == CKR_OK, "DestroyObject ok");
    rv = f->C_DestroyObject(sess, dataObj);
    CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "double destroy invalid");
    {
      CK_BYTE buf[64];
      CK_ATTRIBUTE g[] = { { CKA_LABEL, buf, sizeof(buf) } };
      rv = f->C_GetAttributeValue(sess, dataObj, g, 1);
      CHECKC(rv == CKR_OBJECT_HANDLE_INVALID, "destroyed object unreadable");
    }
    rv = f->C_DestroyObject(sess, copyObj);
    CHECKC(rv == CKR_OK, "copy destroyed");
    rv = f->C_DestroyObject(sess, privObj);
    CHECKC(rv == CKR_OBJECT_HANDLE_INVALID,
           "hidden object undestroyable while logged out");
}
