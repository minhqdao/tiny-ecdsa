#ifndef TECDSA_UTIL_H
#define TECDSA_UTIL_H

#include <stddef.h>

/* Overwrite memory with zeros in a way the compiler may not optimize away. */
void secure_zero(void* p, size_t n);

#endif
