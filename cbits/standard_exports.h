/* The Haskell exports behind the standard surface, as GHC writes them: a C
 * call that does not fit its Haskell function is a compile error. */
#ifndef HASKOKI_STANDARD_EXPORTS_H
#define HASKOKI_STANDARD_EXPORTS_H

#include <stdint.h>

#include "Haskoki/FFI/Standard/Async_stub.h"
#include "Haskoki/FFI/Standard/Cipher_stub.h"
#include "Haskoki/FFI/Standard/Crypto_stub.h"
#include "Haskoki/FFI/Standard/Instance_stub.h"
#include "Haskoki/FFI/Standard/Message_stub.h"
#include "Haskoki/FFI/Standard/Object_stub.h"
#include "Haskoki/FFI/Standard/Provision_stub.h"
#include "Haskoki/FFI/Standard/Publish_stub.h"
#include "Haskoki/FFI/Standard/Session_stub.h"
#include "Haskoki/FFI/Standard/Sign_stub.h"
#include "Haskoki/FFI/Standard/Wrap_stub.h"

#endif
