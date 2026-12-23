// Minimal Arduino shim for building MeshCore on a host.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "Stream.h"

static inline char* ltoa(long value, char* buf, int radix) {
  (void)radix;  // only base 10 is used by MeshCore
  // MeshCore passes int32_t values: 11 characters and a NUL. A larger bound
  // than the caller's buffer aborts under _FORTIFY_SOURCE (Ubuntu's default).
  snprintf(buf, 12, "%ld", value);
  return buf;
}
