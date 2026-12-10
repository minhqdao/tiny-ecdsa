#ifndef TECDSA_UTIL_H
#define TECDSA_UTIL_H

#include <stddef.h>

#ifdef TECDSA_CTCHECK
#include <valgrind/memcheck.h>
/* Tells Valgrind this memory is public from now on. Only used by
 * `make ctcheck`; compiles to nothing otherwise. */
#define ct_declassify(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define ct_declassify(p, n) ((void)0)
#endif

/* Overwrite memory with zeros in a way the compiler may not optimize away. */
void secure_zero(void* p, size_t n);

#endif
