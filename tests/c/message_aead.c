/* message_aead.c: AEAD message legs (AES-GCM, AES-CCM, ChaCha20-Poly1305
 * KAT + generator; split of message_routed.c, verbatim; the driver calls
 * aead_legs() in the original position).
 */
#define _POSIX_C_SOURCE 200809L
#define CK_PTR *
#define CK_DECLARE_FUNCTION(returnType, name) returnType name
#define CK_DECLARE_FUNCTION_POINTER(returnType, name) returnType (*name)
#define CK_CALLBACK_FUNCTION(returnType, name) returnType (*name)
#include "pkcs11.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "message_routed.h"

static CK_BYTE gcmAad[8] = {'a','a','d','-','d','a','t','a'};
static CK_BYTE gcmPt[16] = {'H','e','l','l','o',' ','G','C','M',' ','w','o','r','l','d','!'};

/* ---- AEAD messages: AES-GCM, AES-CCM and ChaCha20-Poly1305 ---- */

typedef struct {
  const char *name;
  CK_MECHANISM_TYPE mech;
  CK_KEY_TYPE type;
  const char *key, *nonce, *aad, *text, *sealed, *tag;
} AeadKat;
typedef union {
  CK_GCM_MESSAGE_PARAMS gcm;
  CK_CCM_MESSAGE_PARAMS ccm;
  CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS poly;
} AeadParams;
typedef struct { CK_BYTE b[160]; CK_ULONG n; } Bytes;
enum { AEAD_CAP = 160 };

static const AeadKat aeadKats[] = {
  /* The AES-128-GCM vector of OpenSSLSpec (Python cryptography). */
  {"gcm",CKM_AES_GCM,CKK_AES,"000102030405060708090a0b0c0d0e0f","000102030405060708090a0b",
   "6161642d64617461","48656c6c6f2047434d20776f726c6421",
   "db09cba2093bb01706f216e544cf1429","39f0385041afdfd3a2d5a8e8ed69a2e6"},
  /* Wycheproof aes_ccm_test.json, tcId 2. */
  {"ccm",CKM_AES_CCM,CKK_AES,"384ea416ac3c2f51a76e7d8226346d4e","b30c084727ad1c592ac21d12",
   "","35","d7","6be3fd13b7065afc19e3b8a3b96b39fb"},
  /* RFC 8439, 2.8.2. */
  {"chacha-poly",CKM_CHACHA20_POLY1305,CKK_CHACHA20,
   "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f","070000004041424344454647",
   "50515253c0c1c2c3c4c5c6c7",
   "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
   "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
   "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
   "637265656e20776f756c642062652069742e",
   "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
   "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
   "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
   "3ff4def08e4b7a9de576d26586cec64b6116","1ae10b594f09e26a7e902ecbd0600691"},
};

static Bytes unhex(const char *s) {
  Bytes out;
  memset(&out,0,sizeof(out));
  for (;s[0];s+=2) {
    char pair[3]={s[0],s[1],0};
    out.b[out.n++]=(CK_BYTE)strtoul(pair,NULL,16);
  }
  return out;
}
static CK_ULONG aead_params(const AeadKat *k, AeadParams *p, Bytes *nonce, CK_BYTE *tag, CK_ULONG dataLen) {
  memset(p,0,sizeof(*p));
  if (k->mech==CKM_AES_GCM) {
    p->gcm=(CK_GCM_MESSAGE_PARAMS){nonce->b,nonce->n,0,CKG_NO_GENERATE,tag,128};
    return sizeof(p->gcm);
  }
  if (k->mech==CKM_AES_CCM) {
    p->ccm=(CK_CCM_MESSAGE_PARAMS){dataLen,nonce->b,nonce->n,0,CKG_NO_GENERATE,tag,16};
    return sizeof(p->ccm);
  }
  p->poly=(CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS){nonce->b,nonce->n*8,tag};
  return sizeof(p->poly);
}
static void fresh(Bytes *o, CK_ULONG n) { memset(o->b,0xa5,sizeof(o->b)); o->n=n; }
/* The first n bytes are want, the rest of the buffer was not written. */
static int holds(const CK_BYTE *got, const CK_BYTE *want, CK_ULONG n, CK_ULONG cap) {
  if (memcmp(got,want,n)!=0) return 0;
  for (CK_ULONG i=n;i<cap;++i) if (got[i]!=0xa5) return 0;
  return 1;
}
static CK_SESSION_HANDLE aead_session(MessageApi *a) {
  CK_SESSION_HANDLE s=0;
  CK_RV result=a->C_OpenSession(tokenSlot,CKF_SERIAL_SESSION|CKF_RW_SESSION,NULL,NULL,&s);
  rv("aead","open",result,CKR_OK);
  if (result != CKR_OK) exit(1);
  return s;
}

static void aead_kat_legs(MessageApi *a, const AeadKat *k) {
  Bytes key=unhex(k->key), nonce=unhex(k->nonce), aad=unhex(k->aad), text=unhex(k->text);
  Bytes sealed=unhex(k->sealed), wantTag=unhex(k->tag), out, tag, bad=wantTag;
  AeadParams p, broken;
  CK_ULONG half=text.n/2, size;
  CK_MECHANISM m={k->mech,NULL,0};
  CK_SESSION_HANDLE s=aead_session(a);
  CK_OBJECT_HANDLE h=make_key(a,s,k->type,key.b,key.n,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
  CK_OBJECT_HANDLE unusable=make_key(a,s,k->type,key.b,key.n,CK_FALSE,CK_FALSE,CK_FALSE,CK_FALSE);
  size=aead_params(k,&p,&nonce,tag.b,text.n);
  m.pParameter=&p; m.ulParameterLen=size;
  bad.b[0]^=1;
  rv(k->name,"usage-encrypt",a->C_MessageEncryptInit(s,&m,unusable),CKR_KEY_FUNCTION_NOT_PERMITTED);
  rv(k->name,"usage-decrypt",a->C_MessageDecryptInit(s,&m,unusable),CKR_KEY_FUNCTION_NOT_PERMITTED);

  /* The parameter belongs to the calls for a message. The init may have it
   * too, with the right size; a message without it is refused. */
  m.ulParameterLen=size-1;
  rv(k->name,"init-size",a->C_MessageEncryptInit(s,&m,h),CKR_MECHANISM_PARAM_INVALID);
  m.pParameter=NULL; m.ulParameterLen=0;
  rv(k->name,"init-none",a->C_MessageEncryptInit(s,&m,h),CKR_OK);
  fresh(&out,AEAD_CAP);
  rv(k->name,"init-none-no-parameter",a->C_EncryptMessage(s,NULL,0,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  fresh(&out,AEAD_CAP); fresh(&tag,0);
  rv(k->name,"init-none-encrypt",a->C_EncryptMessage(s,&p,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_OK);
  check(k->name,"init-none-bytes",out.n==sealed.n && memcmp(out.b,sealed.b,sealed.n)==0 && memcmp(tag.b,wantTag.b,16)==0);
  rv(k->name,"init-none-final",a->C_MessageEncryptFinal(s),CKR_OK);
  rv(k->name,"init-none-decrypt",a->C_MessageDecryptInit(s,&m,h),CKR_OK);
  fresh(&out,AEAD_CAP);
  rv(k->name,"init-none-opens",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,sealed.b,sealed.n,out.b,&out.n),CKR_OK);
  check(k->name,"init-none-text",out.n==text.n && memcmp(out.b,text.b,text.n)==0);
  rv(k->name,"init-none-decrypt-final",a->C_MessageDecryptFinal(s),CKR_OK);
  m.pParameter=&p; m.ulParameterLen=size;

  /* One call. A query and a small buffer use up nothing. */
  rv(k->name,"encrypt-init",a->C_MessageEncryptInit(s,&m,h),CKR_OK);
  fresh(&out,0); fresh(&tag,0);
  rv(k->name,"query",a->C_EncryptMessage(s,&p,size,aad.b,aad.n,text.b,text.n,NULL,&out.n),CKR_OK);
  check(k->name,"query-length",out.n==text.n);
  fresh(&out,text.n-1);
  rv(k->name,"short",a->C_EncryptMessage(s,&p,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_BUFFER_TOO_SMALL);
  check(k->name,"short-clean",out.n==text.n && holds(out.b,out.b,0,AEAD_CAP) && holds(tag.b,tag.b,0,AEAD_CAP));
  rv(k->name,"encrypt",a->C_EncryptMessage(s,&p,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_OK);
  check(k->name,"encrypt-bytes",out.n==sealed.n && holds(out.b,sealed.b,sealed.n,AEAD_CAP));
  check(k->name,"encrypt-tag",holds(tag.b,wantTag.b,16,AEAD_CAP));

  /* The same key, nonce and AAD with C_Encrypt. */
  {
    CK_GCM_PARAMS gp={nonce.b,nonce.n,nonce.n*8,aad.b,aad.n,128};
    CK_CCM_PARAMS cp={text.n,nonce.b,nonce.n,aad.b,aad.n,16};
    CK_SALSA20_CHACHA20_POLY1305_PARAMS pp={nonce.b,nonce.n*8,aad.b,aad.n};
    CK_MECHANISM classic={k->mech,&gp,sizeof(gp)};
    CK_SESSION_HANDLE s2=aead_session(a);
    CK_OBJECT_HANDLE h2=make_key(a,s2,k->type,key.b,key.n,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    Bytes one;
    if (k->mech==CKM_AES_CCM) { classic.pParameter=&cp; classic.ulParameterLen=sizeof(cp); }
    if (k->mech==CKM_CHACHA20_POLY1305) { classic.pParameter=&pp; classic.ulParameterLen=sizeof(pp); }
    fresh(&one,AEAD_CAP);
    rv(k->name,"classic-init",a->C_EncryptInit(s2,&classic,h2),CKR_OK);
    rv(k->name,"classic",a->C_Encrypt(s2,text.b,text.n,one.b,&one.n),CKR_OK);
    check(k->name,"classic-same",one.n==out.n+16 && memcmp(one.b,out.b,out.n)==0 && memcmp(one.b+out.n,tag.b,16)==0);
    rv(k->name,"classic-close",a->C_CloseSession(s2),CKR_OK);
  }

  /* Bad structures leave the operation usable and write nothing. */
  fresh(&out,AEAD_CAP);
  rv(k->name,"size",a->C_EncryptMessage(s,&p,size-1,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  rv(k->name,"none",a->C_EncryptMessage(s,NULL,0,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  aead_params(k,&broken,&nonce,NULL,text.n);
  rv(k->name,"null-tag",a->C_EncryptMessage(s,&broken,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  aead_params(k,&broken,&nonce,tag.b,text.n);
  if (k->mech==CKM_AES_GCM) broken.gcm.pIv=NULL;
  else if (k->mech==CKM_AES_CCM) broken.ccm.pNonce=NULL;
  else broken.poly.pNonce=NULL;
  rv(k->name,"null-nonce",a->C_EncryptMessage(s,&broken,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  aead_params(k,&broken,&nonce,tag.b,text.n);
  if (k->mech==CKM_AES_GCM) broken.gcm.ulTagBits=129;
  else if (k->mech==CKM_AES_CCM) broken.ccm.ulMACLen=5;
  else broken.poly.ulNonceLen=95;
  rv(k->name,"bad-length",a->C_EncryptMessage(s,&broken,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_MECHANISM_PARAM_INVALID);
  check(k->name,"bad-clean",out.n==AEAD_CAP && holds(out.b,out.b,0,AEAD_CAP));
  if (k->mech==CKM_AES_CCM) {
    aead_params(k,&broken,&nonce,tag.b,text.n+1);
    rv(k->name,"data-length",a->C_EncryptMessage(s,&broken,size,aad.b,aad.n,text.b,text.n,out.b,&out.n),CKR_DATA_LEN_RANGE);
  }

  /* In parts: the output comes with the last one. */
  rv(k->name,"begin-none",a->C_EncryptMessageBegin(s,NULL,0,aad.b,aad.n),CKR_MECHANISM_PARAM_INVALID);
  rv(k->name,"begin",a->C_EncryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OK);
  rv(k->name,"begin-twice",a->C_EncryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OPERATION_ACTIVE);
  fresh(&out,AEAD_CAP); fresh(&tag,0);
  rv(k->name,"next",a->C_EncryptMessageNext(s,&p,size,text.b,half,out.b,&out.n,0),CKR_OK);
  check(k->name,"next-empty",out.n==0 && holds(out.b,out.b,0,AEAD_CAP));
  rv(k->name,"end-query",a->C_EncryptMessageNext(s,&p,size,text.b+half,text.n-half,NULL,&out.n,CKF_END_OF_MESSAGE),CKR_OK);
  check(k->name,"end-query-length",out.n==text.n);
  out.n=text.n-1;
  rv(k->name,"end-short",a->C_EncryptMessageNext(s,&p,size,text.b+half,text.n-half,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_BUFFER_TOO_SMALL);
  check(k->name,"end-short-clean",out.n==text.n && holds(out.b,out.b,0,AEAD_CAP) && holds(tag.b,tag.b,0,AEAD_CAP));
  rv(k->name,"end",a->C_EncryptMessageNext(s,&p,size,text.b+half,text.n-half,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_OK);
  check(k->name,"end-bytes",out.n==sealed.n && holds(out.b,sealed.b,sealed.n,AEAD_CAP) && holds(tag.b,wantTag.b,16,AEAD_CAP));
  /* A failed last part ends the message, not the operation. */
  rv(k->name,"rebegin",a->C_EncryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OK);
  rv(k->name,"end-none",a->C_EncryptMessageNext(s,NULL,0,text.b,text.n,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_MECHANISM_PARAM_INVALID);
  rv(k->name,"begin-after-error",a->C_EncryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OK);
  out.n=AEAD_CAP;
  rv(k->name,"end-after-error",a->C_EncryptMessageNext(s,&p,size,text.b,text.n,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_OK);
  rv(k->name,"encrypt-final",a->C_MessageEncryptFinal(s),CKR_OK);

  /* Decryption takes the tag from pTag and gives nothing unverified. */
  rv(k->name,"decrypt-init",a->C_MessageDecryptInit(s,&m,h),CKR_OK);
  tag=bad; fresh(&out,AEAD_CAP);
  rv(k->name,"wrong-tag",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,sealed.b,sealed.n,out.b,&out.n),CKR_AEAD_DECRYPT_FAILED);
  check(k->name,"wrong-tag-clean",out.n==AEAD_CAP && holds(out.b,out.b,0,AEAD_CAP));
  tag=wantTag;
  rv(k->name,"decrypt-query",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,sealed.b,sealed.n,NULL,&out.n),CKR_OK);
  check(k->name,"decrypt-query-length",out.n==text.n);
  rv(k->name,"decrypt",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,sealed.b,sealed.n,out.b,&out.n),CKR_OK);
  check(k->name,"decrypt-bytes",out.n==text.n && holds(out.b,text.b,text.n,AEAD_CAP));
  out=sealed;
  rv(k->name,"decrypt-in-place",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,out.b,out.n,out.b,&out.n),CKR_OK);
  check(k->name,"decrypt-in-place-bytes",out.n==text.n && memcmp(out.b,text.b,text.n)==0);
  tag=bad; fresh(&out,AEAD_CAP);
  rv(k->name,"decrypt-begin",a->C_DecryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OK);
  rv(k->name,"decrypt-next",a->C_DecryptMessageNext(s,NULL,0,sealed.b,half,out.b,&out.n,0),CKR_OK);
  out.n=AEAD_CAP;
  rv(k->name,"decrypt-end-wrong",a->C_DecryptMessageNext(s,&p,size,sealed.b+half,sealed.n-half,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_AEAD_DECRYPT_FAILED);
  check(k->name,"decrypt-end-wrong-clean",out.n==AEAD_CAP && holds(out.b,out.b,0,AEAD_CAP));
  tag=wantTag;
  rv(k->name,"decrypt-rebegin",a->C_DecryptMessageBegin(s,&p,size,aad.b,aad.n),CKR_OK);
  rv(k->name,"decrypt-renext",a->C_DecryptMessageNext(s,&p,size,sealed.b,half,out.b,&out.n,0),CKR_OK);
  out.n=AEAD_CAP;
  rv(k->name,"decrypt-end",a->C_DecryptMessageNext(s,&p,size,sealed.b+half,sealed.n-half,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_OK);
  check(k->name,"decrypt-end-bytes",out.n==text.n && holds(out.b,text.b,text.n,AEAD_CAP));
  rv(k->name,"decrypt-final",a->C_MessageDecryptFinal(s),CKR_OK);

  /* No text, only a tag. */
  aead_params(k,&p,&nonce,tag.b,0);
  rv(k->name,"empty-encrypt-init",a->C_MessageEncryptInit(s,&m,h),CKR_OK);
  fresh(&out,0); fresh(&tag,0);
  rv(k->name,"empty-encrypt",a->C_EncryptMessage(s,&p,size,aad.b,aad.n,NULL,0,out.b,&out.n),CKR_OK);
  check(k->name,"empty-encrypt-clean",out.n==0 && holds(out.b,out.b,0,AEAD_CAP) && !holds(tag.b,tag.b,0,16));
  rv(k->name,"empty-encrypt-final",a->C_MessageEncryptFinal(s),CKR_OK);
  rv(k->name,"empty-decrypt-init",a->C_MessageDecryptInit(s,&m,h),CKR_OK);
  rv(k->name,"empty-decrypt",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,NULL,0,out.b,&out.n),CKR_OK);
  tag.b[0]^=1;
  rv(k->name,"empty-wrong-tag",a->C_DecryptMessage(s,&p,size,aad.b,aad.n,NULL,0,out.b,&out.n),CKR_AEAD_DECRYPT_FAILED);
  rv(k->name,"empty-decrypt-final",a->C_MessageDecryptFinal(s),CKR_OK);
  rv(k->name,"close",a->C_CloseSession(s),CKR_OK);
}

/* One message with a generated IV; the result must open with that IV. */
static CK_RV made_iv(MessageApi *a, CK_SESSION_HANDLE s, CK_SESSION_HANDLE opener, CK_GCM_MESSAGE_PARAMS *p, const char *leg) {
  Bytes out, back;
  CK_RV result;
  fresh(&out,AEAD_CAP); fresh(&back,AEAD_CAP);
  result=a->C_EncryptMessage(s,p,sizeof(*p),gcmAad,8,gcmPt,16,out.b,&out.n);
  if (result != CKR_OK) return result;
  rv(leg,"opens",a->C_DecryptMessage(opener,p,sizeof(*p),gcmAad,8,out.b,out.n,back.b,&back.n),CKR_OK);
  check(leg,"opens-bytes",back.n==16 && memcmp(back.b,gcmPt,16)==0);
  return CKR_OK;
}

static void aead_generator_legs(MessageApi *a) {
  static const struct { const char *name; CK_GENERATOR_FUNCTION g; } gens[] = {
    {"generate",CKG_GENERATE},{"counter",CKG_GENERATE_COUNTER},
    {"random",CKG_GENERATE_RANDOM},{"counter-xor",CKG_GENERATE_COUNTER_XOR}};
  CK_GCM_MESSAGE_PARAMS initial={gcmNonce,12,0,CKG_NO_GENERATE,NULL,128};
  CK_MECHANISM m={CKM_AES_GCM,&initial,sizeof(initial)};
  CK_SESSION_HANDLE s=aead_session(a), d=aead_session(a);
  CK_BYTE ivs[4][12], tag[16];
  CK_ULONG n;
  /* Counters live in the key material, so each block mints with fresh
   * bytes and the pins start at zero, like a fresh key would. */
  for (unsigned g=0;g<4;++g) {
    const char *name=gens[g].name;
    CK_BYTE nonce[12], material[16];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,32,gens[g].g,tag,128};
    int distinct=1, prefix=1;
    memcpy(nonce,gcmNonce,12);
    memcpy(material,gcmKeyBytes,16); material[0]^=(CK_BYTE)(g+1);
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    rv(name,"opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv(name,"init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    for (unsigned i=0;i<4;++i) {
      /* The buffer keeps the last IV, as a caller's does. A query makes
       * no IV. */
      memcpy(ivs[i],nonce,12);
      rv(name,"query",a->C_EncryptMessage(s,&p,sizeof(p),NULL,0,gcmPt,16,NULL,&n),CKR_OK);
      check(name,"query-no-iv",memcmp(ivs[i],nonce,12)==0);
      rv(name,"message",made_iv(a,s,d,&p,name),CKR_OK);
      memcpy(ivs[i],nonce,12);
      prefix&=memcmp(nonce,gcmNonce,4)==0;
      for (unsigned j=0;j<i;++j) distinct&=memcmp(ivs[i],ivs[j],12)!=0;
      if (gens[g].g==CKG_GENERATE_COUNTER) {
        CK_BYTE want[12]={0,1,2,3,0,0,0,0,0,0,0,(CK_BYTE)i};
        check(name,"value",memcmp(nonce,want,12)==0);
      }
      if (gens[g].g==CKG_GENERATE_COUNTER_XOR) {
        CK_BYTE want[12];
        memcpy(want,gcmNonce,12); want[11]^=(CK_BYTE)i;
        check(name,"value",memcmp(nonce,want,12)==0);
      }
    }
    check(name,"distinct",distinct);
    check(name,"fixed-bits",prefix);
    /* In parts, the IV is there after the begin and the structure stays. */
    {
      Bytes out, back;
      fresh(&out,AEAD_CAP); fresh(&back,AEAD_CAP);
      rv(name,"begin",a->C_EncryptMessageBegin(s,&p,sizeof(p),gcmAad,8),CKR_OK);
      memcpy(ivs[0],nonce,12);
      check(name,"begin-iv",memcmp(ivs[3],nonce,12)!=0);
      rv(name,"end",a->C_EncryptMessageNext(s,&p,sizeof(p),gcmPt,16,out.b,&out.n,CKF_END_OF_MESSAGE),CKR_OK);
      check(name,"end-same-iv",memcmp(ivs[0],nonce,12)==0);
      rv(name,"parts-open",a->C_DecryptMessage(d,&p,sizeof(p),gcmAad,8,out.b,out.n,back.b,&back.n),CKR_OK);
    }
    /* A saved counter could be restored and give its IVs again. */
    rv(name,"no-saved-state",a->C_GetOperationState(s,NULL,&n),CKR_STATE_UNSAVEABLE);
    p.ulIvFixedBits=40;
    rv(name,"one-way",made_iv(a,s,d,&p,name),CKR_MECHANISM_PARAM_INVALID);
    p.ivGenerator=CKG_NO_GENERATE; p.ulIvFixedBits=0;
    memcpy(nonce,gcmNonce,12);
    rv(name,"own-iv",made_iv(a,s,d,&p,name),CKR_OK);
    check(name,"own-iv-kept",memcmp(nonce,gcmNonce,12)==0);
    rv(name,"final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv(name,"opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  {
    /* A key's counter map and layout pin on first use: across
     * operations, a generator switch or a fixed-bits change refuses
     * instead of minting a repeat, while a zero-basis XOR shares
     * the plain map. */
    CK_BYTE nonce[12], material[16];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,32,CKG_GENERATE_COUNTER,tag,128};
    memcpy(nonce,gcmNonce,12);
    memcpy(material,gcmKeyBytes,16); material[0]^=0x80;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    rv("pinned","opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("pinned","init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    rv("pinned","first",made_iv(a,s,d,&p,"pinned"),CKR_OK);
    rv("pinned","final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("pinned","opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
    rv("pinned","re-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("pinned","re-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    p.ulIvFixedBits=40;
    rv("pinned","layout-change",made_iv(a,s,d,&p,"pinned"),CKR_MECHANISM_PARAM_INVALID);
    p.ulIvFixedBits=32;
    rv("pinned","layout-back",made_iv(a,s,d,&p,"pinned"),CKR_OK);
    rv("pinned","re-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("pinned","re-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
    rv("pinned","xor-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("pinned","xor-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    p.ivGenerator=CKG_GENERATE_COUNTER_XOR;
    memset(nonce,0,12);
    rv("pinned","zero-xor-shares",made_iv(a,s,d,&p,"pinned"),CKR_OK);
    rv("pinned","xor-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("pinned","xor-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
    rv("pinned","nz-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("pinned","nz-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    memcpy(nonce,gcmNonce,12); nonce[11]^=0x55;
    rv("pinned","gen-switch",made_iv(a,s,d,&p,"pinned"),CKR_MECHANISM_PARAM_INVALID);
    rv("pinned","nz-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("pinned","nz-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  {
    /* A zeroed XOR buffer evolves within one operation (0, 0, 1):
     * the key check must not mistake the third call's buffer for a
     * new basis. */
    CK_BYTE nonce[12], material[16];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,32,CKG_GENERATE_COUNTER_XOR,tag,128};
    memset(nonce,0,12);
    memcpy(material,gcmKeyBytes,16); material[0]^=0x81;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    rv("zeroxor","opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("zeroxor","init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    for (unsigned i=0;i<3;++i) {
      rv("zeroxor","message",made_iv(a,s,d,&p,"zeroxor"),CKR_OK);
      check("zeroxor","value",nonce[11]==i);
    }
    rv("zeroxor","final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("zeroxor","opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  {
    CK_BYTE nonce[12], material[16];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,94,CKG_GENERATE_COUNTER,tag,128};
    memcpy(nonce,gcmNonce,12);
    memcpy(material,gcmKeyBytes,16); material[0]^=0x10;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    rv("generator","small-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("generator","small-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    p.ulIvFixedBits=97;
    rv("generator","too-many-fixed",made_iv(a,s,d,&p,"generator"),CKR_MECHANISM_PARAM_INVALID);
    p.ulIvFixedBits=40; p.ivGenerator=CKG_GENERATE_RANDOM;
    rv("generator","random-too-few",made_iv(a,s,d,&p,"generator"),CKR_MECHANISM_PARAM_INVALID);
    p.ivGenerator=5;
    rv("generator","unknown",made_iv(a,s,d,&p,"generator"),CKR_MECHANISM_PARAM_INVALID);
    p.ivGenerator=CKG_GENERATE_COUNTER; p.ulIvFixedBits=94;
    /* A short buffer spends no counter value: the four values stay. */
    { CK_ULONG need=1; CK_BYTE tiny[1];
      rv("generator","small-short",a->C_EncryptMessage(s,&p,sizeof(p),NULL,0,gcmPt,16,tiny,&need),CKR_BUFFER_TOO_SMALL); }
    for (unsigned i=0;i<4;++i) rv("generator","small",made_iv(a,s,d,&p,"generator"),CKR_OK);
    memcpy(ivs[0],nonce,12);
    rv("generator","used-up",made_iv(a,s,d,&p,"generator"),CKR_FUNCTION_FAILED);
    rv("generator","used-up-begin",a->C_EncryptMessageBegin(s,&p,sizeof(p),NULL,0),CKR_FUNCTION_FAILED);
    check("generator","used-up-clean",memcmp(ivs[0],nonce,12)==0);
    rv("generator","small-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("generator","small-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  {
    /* The same generators make CCM nonces. */
    CK_BYTE nonce[12]={0}, text=0x35, out=0, material[16];
    CK_CCM_MESSAGE_PARAMS p={1,nonce,12,0,CKG_GENERATE_COUNTER,tag,16};
    CK_MECHANISM ccm={CKM_AES_CCM,&p,sizeof(p)};
    memcpy(material,gcmKeyBytes,16); material[0]^=0x20;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    rv("generator","ccm-init",a->C_MessageEncryptInit(s,&ccm,key),CKR_OK);
    /* A rejected call pins nothing: the retry with a valid nonce works. */
    { CK_CCM_MESSAGE_PARAMS bad={1,nonce,14,88,CKG_GENERATE_COUNTER,tag,16};
      n=1;
      rv("generator","ccm-bad-nonce",a->C_EncryptMessage(s,&bad,sizeof(bad),NULL,0,&text,1,&out,&n),CKR_MECHANISM_PARAM_INVALID); }
    for (unsigned i=0;i<3;++i) {
      n=1;
      rv("generator","ccm",a->C_EncryptMessage(s,&p,sizeof(p),NULL,0,&text,1,&out,&n),CKR_OK);
      check("generator","ccm-value",nonce[11]==i);
    }
    rv("generator","ccm-final",a->C_MessageEncryptFinal(s),CKR_OK);
  }
  {
    /* A new operation on the same key continues the counter: IVs
     * never repeat for one key (NIST SP 800-38D). */
    CK_BYTE nonce[12], material[16];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,32,CKG_GENERATE_COUNTER,tag,128};
    memcpy(material,gcmKeyBytes,16); material[0]^=0x40;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    memcpy(nonce,gcmNonce,12);
    rv("generator","again-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("generator","again-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    rv("generator","again-first",made_iv(a,s,d,&p,"generator"),CKR_OK);
    check("generator","again-first-value",nonce[11]==0);
    rv("generator","again-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("generator","again-init2",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    rv("generator","again-second",made_iv(a,s,d,&p,"generator"),CKR_OK);
    check("generator","again-second-value",nonce[11]==1);
    rv("generator","again-final2",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("generator","again-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  {
    /* XOR keeps its basis across operations: a new operation on
     * the same key reusing the IV buffer must not repeat an IV. */
    CK_BYTE nonce[12], material[16], first[12], second[12], fourth[12];
    CK_GCM_MESSAGE_PARAMS p={nonce,12,32,CKG_GENERATE_COUNTER_XOR,tag,128};
    memcpy(material,gcmKeyBytes,16); material[0]^=0x41;
    CK_OBJECT_HANDLE key=make_key(a,s,CKK_AES,material,16,CK_TRUE,CK_TRUE,CK_FALSE,CK_FALSE);
    memcpy(nonce,gcmNonce,12);
    rv("generator","xor-opener",a->C_MessageDecryptInit(d,&m,key),CKR_OK);
    rv("generator","xor-init",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    rv("generator","xor-first",made_iv(a,s,d,&p,"generator"),CKR_OK);
    memcpy(first,nonce,12);
    rv("generator","xor-second",made_iv(a,s,d,&p,"generator"),CKR_OK);
    memcpy(second,nonce,12);
    rv("generator","xor-third",made_iv(a,s,d,&p,"generator"),CKR_OK);
    rv("generator","xor-final",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("generator","xor-init2",a->C_MessageEncryptInit(s,&m,key),CKR_OK);
    rv("generator","xor-fourth",made_iv(a,s,d,&p,"generator"),CKR_OK);
    memcpy(fourth,nonce,12);
    check("generator","xor-no-repeat",
      memcmp(fourth,first,12)!=0 && memcmp(fourth,second,12)!=0);
    rv("generator","xor-final2",a->C_MessageEncryptFinal(s),CKR_OK);
    rv("generator","xor-opener-final",a->C_MessageDecryptFinal(d),CKR_OK);
  }
  rv("generator","close-opener",a->C_CloseSession(d),CKR_OK);
  rv("generator","close",a->C_CloseSession(s),CKR_OK);
}

void aead_legs(MessageApi *a) {
  for (size_t i=0;i<sizeof(aeadKats)/sizeof(aeadKats[0]);++i) aead_kat_legs(a,&aeadKats[i]);
  aead_generator_legs(a);
}
