/* tests/c/routed_common.h -- what the routed drivers share.
 * routed_secret_key is for any of them. With ROUTED_NAME (the prefix of
 * every line) defined, it also carries the verdict lines and the main
 * function of dual_routed, recover_routed and cfb64_kept.
 * Include after "pkcs11.h", the system headers and "prelude.h". */
#ifndef HASKOKI_ROUTED_COMMON_H
#define HASKOKI_ROUTED_COMMON_H

/* A non-private session secret key with the four usage flags. */
static inline CK_RV routed_secret_key(CK_C_CreateObject create,
    CK_SESSION_HANDLE session, CK_KEY_TYPE type, CK_BYTE *value, CK_ULONG n,
    CK_BBOOL enc, CK_BBOOL dec, CK_BBOOL sign, CK_BBOOL verify,
    CK_OBJECT_HANDLE *key) {
  CK_OBJECT_CLASS cls=CKO_SECRET_KEY;
  CK_BBOOL no=CK_FALSE;
  CK_ATTRIBUTE attrs[] = {
    {CKA_CLASS,&cls,sizeof(cls)}, {CKA_KEY_TYPE,&type,sizeof(type)},
    {CKA_TOKEN,&no,sizeof(no)}, {CKA_PRIVATE,&no,sizeof(no)},
    {CKA_VALUE,value,n}, {CKA_ENCRYPT,&enc,sizeof(enc)},
    {CKA_DECRYPT,&dec,sizeof(dec)}, {CKA_SIGN,&sign,sizeof(sign)},
    {CKA_VERIFY,&verify,sizeof(verify)}
  };
  return create(session,attrs,sizeof(attrs)/sizeof(attrs[0]),key);
}

#ifdef ROUTED_NAME
static int failures;
static char ver[8];
static CK_SLOT_ID tokenSlot;
static char configPath[256];

static void check(const char *entry, const char *leg, int good) {
  printf(ROUTED_NAME ":%s/%s/%s check=%s\n",entry,leg,ver,good ? "ok" : "FAIL");
  if (!good) ++failures;
}
static void rv(const char *entry, const char *leg, CK_RV got, CK_RV want) {
  printf(ROUTED_NAME ":%s/%s/%s rv=0x%lx expected=0x%lx\n",entry,leg,ver,(unsigned long)got,(unsigned long)want);
  if (got != want) ++failures;
}
static int want_leg(const char *which, const char *name) {
  return strcmp(which,"all")==0 || strcmp(which,name)==0;
}

/* Initialize and take the first token slot. Returns 0, else 1. */
static int routed_begin(CK_C_Initialize initialize, CK_C_GetSlotList getSlotList) {
  CK_SLOT_ID slots[16]; CK_ULONG count=16;
  CK_RV result=initialize(NULL);
  rv("C_Initialize","live",result,CKR_OK);
  if (result != CKR_OK) return 1;
  result=getSlotList(CK_TRUE,slots,&count);
  rv("C_GetSlotList","token-present",result,CKR_OK);
  if (result != CKR_OK || count==0 || count>16) return 1;
  tokenSlot=slots[0];
  return 0;
}

/* The main function: <module> [--version V] [--legs L]. legs lists the
 * accepted L, ending in NULL. run gets the table of version number v
 * (0 = 2.40, 1 to 3 = 3.0 to 3.2) and returns 0 when its legs ran. */
static int routed_main(int argc, char **argv, const char *configTag,
    const char *program, const char *const *legs,
    int (*run)(unsigned v, void *table, const char *which)) {
  static const char *labels[4]={"2.40","3.0","3.1","3.2"};
  const char *onlyVer=NULL, *which="all";
  void *module;
  CK_C_GetFunctionList getList;
  CK_C_GetInterface getInterface;
  const char *topology;
  int argi, known=0, ran=0;
  unsigned v;
  if (argc<2) return 2;
  for (argi=2;argi<argc;++argi) {
    if (strcmp(argv[argi],"--version")==0 && argi+1<argc) { onlyVer=argv[++argi]; }
    else if (strcmp(argv[argi],"--legs")==0 && argi+1<argc) { which=argv[++argi]; }
    else return 2;
  }
  for (;*legs!=NULL;++legs) if (strcmp(which,*legs)==0) break;
  if (*legs==NULL) return 2;
  for (v=0;v<4;++v) if (onlyVer==NULL || strcmp(onlyVer,labels[v])==0) known=1;
  if (!known) return 2;
  if (setvbuf(stdout,NULL,_IOLBF,0)!=0) return 2;
  topology=getenv("HASKOKI_CONSUMER_TOPOLOGY");
  printf("topology: %s\n",topology && strcmp(topology,"proxy")==0 ? "proxy" : "direct");
  hsk_write_default_config(configPath, sizeof(configPath), configTag);
  module=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
  if (!module) { fprintf(stderr,"module could not load\n"); return 2; }
  getList=(CK_C_GetFunctionList)dlsym(module,"C_GetFunctionList");
  getInterface=(CK_C_GetInterface)dlsym(module,"C_GetInterface");
  if (!getList || !getInterface) return 2;
  for (v=0;v<4;++v) {
    void *table=NULL;
    CK_RV result;
    if (onlyVer!=NULL && strcmp(onlyVer,labels[v])!=0) continue;
    snprintf(ver,sizeof(ver),"%s",labels[v]);
    if (v==0) {
      CK_FUNCTION_LIST_PTR list=NULL;
      result=getList(&list);
      rv("C_GetFunctionList","discover-before-init",result,CKR_OK);
      if (result != CKR_OK || !list) return 1;
      check("C_GetFunctionList","version",list->version.major==2 && list->version.minor==40);
      table=list;
    } else {
      CK_VERSION version={3,(CK_BYTE)(v-1)};
      CK_INTERFACE_PTR interface=NULL;
      const CK_VERSION *got;
      result=getInterface(NULL,&version,&interface,0);
      rv("C_GetInterface","discover-before-init",result,CKR_OK);
      if (result != CKR_OK || !interface || !interface->pFunctionList) return 1;
      table=interface->pFunctionList;
      got=(const CK_VERSION *)table;
      check("C_GetInterface","version",got->major==3 && got->minor==version.minor);
    }
    if (run(v,table,which) != 0) return 1;
    ran=1;
  }
  dlclose(module);
  unlink(configPath);
  if (!ran) return 2;
  printf(ROUTED_NAME ":summary legs=%s failed=%d\n",which,failures);
  if (failures) return 1;
  printf("PASS: %s (%s)\n",program,which);
  return 0;
}
#endif /* ROUTED_NAME */

#endif /* HASKOKI_ROUTED_COMMON_H */
