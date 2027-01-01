#define _POSIX_C_SOURCE 200809L
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "prelude.h"
#define ROUTED_NAME "cfb64"
#include "routed_common.h"

/* CFB64 kept-refusal proof: CKM_AES_CFB64 (0x00002105) stays
 * unadvertised and refused on every versioned table. List legs pin
 * its absence from C_GetMechanismList; info legs pin the
 * CKR_MECHANISM_INVALID refusal from C_GetMechanismInfo; init legs
 * pin the CKR_MECHANISM_INVALID refusal from C_EncryptInit and
 * C_DecryptInit with a plausible 16-byte IV, plus a follow-up
 * C_EncryptInit on CKM_AES_CBC proving no state change.
 *
 * Usage: cfb64_kept <module> [--version 2.40|3.0|3.1|3.2]
 *                           [--legs kept|all]
 * Exit 0 iff every selected leg passes; 1 on any leg failure; 2 on
 * setup failure (usage, config, load, discovery).
 */
static CK_BYTE aesBytes[32] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
static CK_BYTE ivBytes[16] = {0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f};

typedef struct {
  CK_C_Initialize C_Initialize;
  CK_C_Finalize C_Finalize;
  CK_C_GetSlotList C_GetSlotList;
  CK_C_GetMechanismList C_GetMechanismList;
  CK_C_GetMechanismInfo C_GetMechanismInfo;
  CK_C_OpenSession C_OpenSession;
  CK_C_CloseSession C_CloseSession;
  CK_C_CreateObject C_CreateObject;
  CK_C_EncryptInit C_EncryptInit;
  CK_C_DecryptInit C_DecryptInit;
} KeptApi;
typedef struct { CK_SESSION_HANDLE session; CK_OBJECT_HANDLE aes; } Fixture;


/* Every table version names these entries alike. */
#define READ_API(name, Table)                                               \
static KeptApi name(Table *table) {                                         \
  KeptApi a;                                                                \
  a.C_Initialize=table->C_Initialize;                                       \
  a.C_Finalize=table->C_Finalize;                                           \
  a.C_GetSlotList=table->C_GetSlotList;                                     \
  a.C_GetMechanismList=table->C_GetMechanismList;                           \
  a.C_GetMechanismInfo=table->C_GetMechanismInfo;                           \
  a.C_OpenSession=table->C_OpenSession;                                     \
  a.C_CloseSession=table->C_CloseSession;                                   \
  a.C_CreateObject=table->C_CreateObject;                                   \
  a.C_EncryptInit=table->C_EncryptInit;                                     \
  a.C_DecryptInit=table->C_DecryptInit;                                     \
  check("C_GetMechanismInfo","slot-present",a.C_GetMechanismInfo != NULL);  \
  check("C_EncryptInit","slot-present",a.C_EncryptInit != NULL);            \
  check("C_DecryptInit","slot-present",a.C_DecryptInit != NULL);            \
  return a;                                                                 \
}
READ_API(read_legacy, CK_FUNCTION_LIST)
READ_API(read_common, CK_FUNCTION_LIST_3_0)
READ_API(read_newest, CK_FUNCTION_LIST_3_2)

/* One session plus one AES-256 usage key per fixture (encrypt and
 * decrypt permitted, so the legs prove mechanism refusal rather
 * than a key-permission refusal). */
static Fixture fixture(KeptApi *a) {
  Fixture f={0,0};
  CK_OBJECT_CLASS cls=CKO_SECRET_KEY;
  CK_KEY_TYPE type=CKK_AES;
  CK_BBOOL no=CK_FALSE, yes=CK_TRUE;
  CK_ATTRIBUTE attrs[]={
    {CKA_CLASS,&cls,sizeof(cls)},{CKA_KEY_TYPE,&type,sizeof(type)},
    {CKA_TOKEN,&no,sizeof(no)},{CKA_VALUE,aesBytes,sizeof(aesBytes)},
    {CKA_ENCRYPT,&yes,sizeof(yes)},{CKA_DECRYPT,&yes,sizeof(yes)}
  };
  CK_RV result=a->C_OpenSession(tokenSlot,CKF_SERIAL_SESSION|CKF_RW_SESSION,NULL,NULL,&f.session);
  rv("setup","fixture-open",result,CKR_OK);
  if (result != CKR_OK || f.session==0) exit(2);
  result=a->C_CreateObject(f.session,attrs,6,&f.aes);
  rv("setup","fixture-key",result,CKR_OK);
  if (result != CKR_OK || f.aes==0) exit(2);
  return f;
}
static void close_fixture(KeptApi *a, Fixture f) {
  rv("setup","fixture-close",a->C_CloseSession(f.session),CKR_OK);
}

static void kept_list(KeptApi *a) {
  CK_MECHANISM_TYPE listed[512];
  CK_ULONG count=0, i;
  int good=1, found=0;
  CK_RV result=a->C_GetMechanismList(tokenSlot,NULL,&count);
  rv("setup","list-query",result,CKR_OK); good &= result==CKR_OK;
  good &= count>0 && count<=512;
  result=a->C_GetMechanismList(tokenSlot,listed,&count);
  rv("setup","list-fill",result,CKR_OK); good &= result==CKR_OK;
  for (i=0;i<count;++i) if (listed[i]==CKM_AES_CFB64) found=1;
  printf("cfb64:kept/list-count/%s count=%lu found=%d\n",ver,(unsigned long)count,found);
  good &= !found;
  check("kept","list",good);
}
static void kept_info(KeptApi *a) {
  CK_MECHANISM_INFO info;
  int good=1;
  CK_RV result;
  memset(&info,0,sizeof(info));
  result=a->C_GetMechanismInfo(tokenSlot,CKM_AES_CFB64,&info);
  rv("kept","info",result,CKR_MECHANISM_INVALID); good &= result==CKR_MECHANISM_INVALID;
  check("kept","info",good);
}
static void kept_init(KeptApi *a) {
  Fixture f=fixture(a);
  CK_MECHANISM m={CKM_AES_CFB64,ivBytes,sizeof(ivBytes)};
  CK_MECHANISM ok={CKM_AES_CBC,ivBytes,sizeof(ivBytes)};
  int good=1;
  CK_RV result;
  result=a->C_EncryptInit(f.session,&m,f.aes);
  rv("kept","init-encrypt",result,CKR_MECHANISM_INVALID); good &= result==CKR_MECHANISM_INVALID;
  result=a->C_DecryptInit(f.session,&m,f.aes);
  rv("kept","init-decrypt",result,CKR_MECHANISM_INVALID); good &= result==CKR_MECHANISM_INVALID;
  result=a->C_EncryptInit(f.session,&ok,f.aes);
  rv("kept","init-followup",result,CKR_OK); good &= result==CKR_OK;
  check("kept","init",good);
  close_fixture(a,f);
}

static void run_legs(KeptApi *a, const char *which) {
  if (want_leg(which,"kept")) {
    kept_list(a);
    kept_info(a);
    kept_init(a);
  }
}

static int run_version(unsigned v, void *table, const char *which) {
  KeptApi a=v==0 ? read_legacy(table) : v<3 ? read_common(table) : read_newest(table);
  if (!a.C_GetMechanismInfo || !a.C_EncryptInit || !a.C_DecryptInit) return 1;
  if (routed_begin(a.C_Initialize,a.C_GetSlotList) != 0) return 1;
  run_legs(&a,which);
  rv("C_Finalize","end",a.C_Finalize(NULL),CKR_OK);
  return 0;
}
int main(int argc, char **argv) {
  static const char *const legs[]={"all","kept",NULL};
  return routed_main(argc,argv,"cfb64-config","cfb64_kept",legs,run_version);
}
