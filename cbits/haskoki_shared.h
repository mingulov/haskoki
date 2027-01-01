/* Codes and structs that C and Haskell both use. Haskell reads them from
 * here through ffi/Haskoki/FFI/CShared.hsc, so the two sides cannot
 * differ. */
#ifndef HASKOKI_SHARED_H
#define HASKOKI_SHARED_H

#include <stdint.h>

/* The most attributes that one template may have. */
#define HSK_TEMPLATE_MAX_ATTRS 64UL

/* The operation slots, for haskoki_std_terminate_slot. */
#define HSK_SLOT_DIGEST 0u
#define HSK_SLOT_SIGN 1u
#define HSK_SLOT_VERIFY 2u
#define HSK_SLOT_ENCRYPT 3u
#define HSK_SLOT_DECRYPT 4u

/* The operations, for haskoki_std_terminate_operation. */
#define HSK_OP_DIGEST 0u
#define HSK_OP_SIGN 1u
#define HSK_OP_VERIFY 2u
#define HSK_OP_ENCRYPT 3u
#define HSK_OP_DECRYPT 4u
#define HSK_OP_SIGN_RECOVER 5u
#define HSK_OP_VERIFY_RECOVER 6u
#define HSK_OP_MESSAGE_ENCRYPT 7u
#define HSK_OP_MESSAGE_DECRYPT 8u
#define HSK_OP_MESSAGE_SIGN 9u
#define HSK_OP_MESSAGE_VERIFY 10u

/* What a call names: settings can differ per token. */
enum { LIVE_MODULE = 0, LIVE_SLOT = 1, LIVE_SESSION = 2 };

/* What happens to the bytes that a call gives out. */
enum { LIVE_AS_IS = 0, LIVE_LONGER = 1, LIVE_LENGTH = 2, LIVE_FLIP = 3 };

/* What the control file does to one call, written by
 * haskoki_std_live_enter(). The rule fields carry an output match decided
 * before the call ran, for the trace once the call has given out bytes. */
typedef struct {
  uint64_t delay_ms;
  uint64_t crash;   /* 1: the process ends here */
  uint64_t reports; /* 1: the call works, then answers `report` */
  uint64_t report;
  uint64_t output; /* LIVE_AS_IS ... */
  uint64_t amount;
  uint64_t refused;       /* 1: the mechanism is refused: answer `report`, do no work */
  char fired[96];         /* the output rule as written, for the trace */
  int64_t rule_slot;      /* -1 when the call names no slot */
  int64_t rule_origin;    /* 0 global, 1 slot */
  char rule_selector[64]; /* the function part */
  int64_t rule_ordinal;
  int64_t rule_index;
  int64_t rule_rev;
  int64_t entry_hide; /* this call's number for hide_mechanisms */
  int64_t entry_attr; /* this call's number for attributes */
  int64_t entry_mech; /* this call's number for mechanisms */
  int64_t entry_rev;  /* the control revision the call entered under */
  /* Only for C: who submitted, for a report or flip that a pending job
   * defers to its completion. */
  const char *submit_name;
  uint64_t submit_handle;
} live_effect;

#endif
