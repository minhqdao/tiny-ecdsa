#include "bigint.h"

void bigint_zero(limb_t* r, size_t n) {
  for (size_t i = 0; i < n; i++) r[i] = 0;
}

void bigint_from_bytes(limb_t* r, size_t n, const uint8_t* in, size_t len) {
  bigint_zero(r, n);
  for (size_t i = 0; i < len; i++) {
    /* byte i counted from the least significant end */
    limb_t byte = in[len - 1 - i];
    r[i / LIMB_BYTES] |= byte << (8 * (i % LIMB_BYTES));
  }
}

void bigint_to_bytes(uint8_t* out, size_t len, const limb_t* a, size_t n) {
  (void)n;
  for (size_t i = 0; i < len; i++) {
    out[len - 1 - i] = (uint8_t)(a[i / LIMB_BYTES] >> (8 * (i % LIMB_BYTES)));
  }
}

int bigint_cmp(const limb_t* a, const limb_t* b, size_t n) {
  limb_t diff = 0, borrow = 0;
  for (size_t i = 0; i < n; i++) {
    dlimb_t t = (dlimb_t)a[i] - b[i] - borrow;
    borrow = (limb_t)(t >> LIMB_BITS) & 1;
    diff |= (limb_t)t;
  }
  return (int)(diff != 0) - 2 * (int)borrow;
}

limb_t bigint_add(limb_t* r, const limb_t* a, const limb_t* b, size_t n) {
  limb_t carry = 0;
  for (size_t i = 0; i < n; i++) {
    dlimb_t t = (dlimb_t)a[i] + b[i] + carry;
    r[i] = (limb_t)t;
    carry = (limb_t)(t >> LIMB_BITS);
  }
  return carry;
}

limb_t bigint_sub(limb_t* r, const limb_t* a, const limb_t* b, size_t n) {
  limb_t borrow = 0;
  for (size_t i = 0; i < n; i++) {
    dlimb_t t = (dlimb_t)a[i] - b[i] - borrow;
    r[i] = (limb_t)t;
    borrow = (limb_t)(t >> LIMB_BITS) & 1;
  }
  return borrow;
}

void bigint_mul(limb_t* r, const limb_t* a, const limb_t* b, size_t n) {
  bigint_zero(r, 2 * n);
  for (size_t i = 0; i < n; i++) {
    limb_t carry = 0;
    for (size_t j = 0; j < n; j++) {
      dlimb_t t = (dlimb_t)a[i] * b[j] + r[i + j] + carry;
      r[i + j] = (limb_t)t;
      carry = (limb_t)(t >> LIMB_BITS);
    }
    r[i + n] = carry;
  }
}

limb_t bigint_shl1(limb_t* r, const limb_t* a, size_t n, limb_t bit) {
  limb_t carry = bit;
  for (size_t i = 0; i < n; i++) {
    limb_t out = a[i] >> (LIMB_BITS - 1);
    r[i] = (a[i] << 1) | carry;
    carry = out;
  }
  return carry;
}

void bigint_select(limb_t* r, const limb_t* a, const limb_t* b, size_t n,
                   limb_t take) {
  limb_t mask = (limb_t)0 - take; /* all ones if take == 1, else 0 */
  for (size_t i = 0; i < n; i++) {
    r[i] = (a[i] & mask) | (b[i] & ~mask);
  }
}

void bigint_copy(limb_t* r, const limb_t* a, size_t n) {
  for (size_t i = 0; i < n; i++) r[i] = a[i];
}

size_t bigint_bitlen(const limb_t* a, size_t n) {
  for (size_t i = n; i-- > 0;) {
    if (a[i] != 0) {
      size_t bits = 0;
      for (limb_t v = a[i]; v != 0; v >>= 1) bits++;
      return i * LIMB_BITS + bits;
    }
  }
  return 0;
}

void bigint_shr(limb_t* r, const limb_t* a, size_t n, unsigned bits) {
  if (bits == 0) {
    bigint_copy(r, a, n);
    return;
  }
  for (size_t i = 0; i < n; i++) {
    limb_t hi = (i + 1 < n) ? a[i + 1] : 0;
    r[i] = (a[i] >> bits) | (hi << (LIMB_BITS - bits));
  }
}

int bigint_is_zero(const limb_t* a, size_t n) {
  limb_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= a[i];
  return acc == 0;
}
