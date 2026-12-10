#include "zx/runtime.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

enum { KEY_BYTES = 32, SIGNATURE_BYTES = 64, MESSAGE_BYTES = 1048576 };

static int digit(unsigned c) {
  if (c >= '0' && c <= '9') {
    return (int)c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return (int)c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return (int)c - 'A' + 10;
  }
  return -1;
}

static int decode(ZxValue value, unsigned char *bytes, size_t length) {
  if (value.type != ZX_STRING || value.heap->length != length * 2) {
    return 0;
  }
  for (size_t i = 0; i < length; i++) {
    int high = digit(value.heap->text[i * 2]), low = digit(value.heap->text[i * 2 + 1]);
    if (high < 0 || low < 0) {
      return 0;
    }
    bytes[i] = (unsigned char)(high * 16 + low);
  }
  return 1;
}

static ZxValue hex(ZxRuntime *r, const unsigned char *bytes, size_t length) {
  static const char digits[] = "0123456789abcdef";
  char text[SIGNATURE_BYTES * 2];
  for (size_t i = 0; i < length; i++) {
    text[i * 2] = digits[bytes[i] >> 4];
    text[i * 2 + 1] = digits[bytes[i] & 15];
  }
  ZxValue value = zx_utf8_bytes(r, text, length * 2);
  OPENSSL_cleanse(text, length * 2);
  return value;
}

static ZxValue reply(ZxRuntime *r, int ok, const char *name, ZxValue value) {
  ZxValue names[] = {zx_utf8(r, "ok"), zx_utf8(r, name)};
  ZxValue values[] = {zx_boolean(ok), value};
  return zx_object(r, names, values, 2);
}

static ZxValue failure(ZxRuntime *r, const char *error) {
  return reply(r, 0, "error", zx_utf8(r, error));
}

// The default OpenSSL provider imports any 32-byte public key. Exclude
// noncanonical y coordinates and all points of order dividing the cofactor.
static int public_key_candidate(const unsigned char key[KEY_BYTES]) {
  static const unsigned char small_order_y[][KEY_BYTES] = {
      {0},
      {1},
      {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
       0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
       0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
      {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
       0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
       0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a}};
  unsigned char y[KEY_BYTES];
  memcpy(y, key, sizeof y);
  y[31] &= 0x7f;
  // The upper bound is p-1 = 2^255-20, the remaining small-order y.
  if (y[31] == 0x7f && y[0] >= 0xec) {
    size_t i = 1;
    while (i < 31 && y[i] == 0xff) {
      i++;
    }
    if (i == 31) {
      return 0;
    }
  }
  for (size_t i = 0; i < sizeof small_order_y / sizeof small_order_y[0]; i++) {
    if (memcmp(y, small_order_y[i], sizeof y) == 0) {
      return 0;
    }
  }
  return 1;
}

typedef enum { GENERATE, PUBLIC, SIGN, VERIFY } Operation;

static ZxValue operate(ZxRuntime *r, Operation op, const ZxValue *a, size_t n) {
  if ((op == PUBLIC && n < 1) || (op == SIGN && n < 2) || (op == VERIFY && n < 3)) {
    return failure(r, "request");
  }
  if ((op == SIGN || op == VERIFY) &&
      (a[1].type != ZX_STRING || a[1].heap->length > MESSAGE_BYTES)) {
    return failure(r, "request");
  }
  unsigned char seed[KEY_BYTES], public_key[KEY_BYTES], signature[SIGNATURE_BYTES];
  size_t key_length = sizeof public_key, seed_length = sizeof seed,
         sig_length = sizeof signature;
  size_t message_length = 0;
  char *message = NULL;
  EVP_PKEY *key = NULL;
  EVP_MD_CTX *ctx = NULL;
  const char *error = "request";
  ZxValue result = zx_void();

  if (op == SIGN || op == VERIFY) {
    message = zx_to_utf8_bytes(r, a[1], &message_length);
    if (message_length > MESSAGE_BYTES) {
      goto done;
    }
  }
  if (op == GENERATE) {
    key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
  } else if (op == VERIFY) {
    if (!decode(a[0], public_key, sizeof public_key) ||
        !decode(a[2], signature, sizeof signature)) {
      goto done;
    }
    if (!public_key_candidate(public_key)) {
      result = reply(r, 1, "valid", zx_boolean(0));
      goto done;
    }
    key = EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, public_key,
                                         sizeof public_key);
  } else {
    if (!decode(a[0], seed, sizeof seed)) {
      goto done;
    }
    key = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, sizeof seed);
  }
  error = "crypto";
  if (!key) {
    goto done;
  }

  if (op == GENERATE || op == PUBLIC) {
    if (EVP_PKEY_get_raw_public_key(key, public_key, &key_length) != 1 ||
        key_length != sizeof public_key) {
      goto done;
    }
    if (op == PUBLIC) {
      result = reply(r, 1, "publicKey", hex(r, public_key, sizeof public_key));
    } else if (EVP_PKEY_get_raw_private_key(key, seed, &seed_length) == 1 &&
               seed_length == sizeof seed) {
      ZxValue names[] = {zx_utf8(r, "publicKey"), zx_utf8(r, "privateKey")};
      ZxValue values[] = {hex(r, public_key, sizeof public_key),
                          hex(r, seed, sizeof seed)};
      result = reply(r, 1, "keys", zx_object(r, names, values, 2));
    }
  } else {
    ctx = EVP_MD_CTX_new();
    if (!ctx) {
      goto done;
    }
    if (op == SIGN) {
      if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
          EVP_DigestSign(ctx, signature, &sig_length, (unsigned char *)message,
                         message_length) == 1 &&
          sig_length == sizeof signature) {
        result = reply(r, 1, "signature", hex(r, signature, sizeof signature));
      }
    } else if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1) {
      int valid = EVP_DigestVerify(ctx, signature, sizeof signature,
                                   (unsigned char *)message, message_length);
      if (valid >= 0) {
        result = reply(r, 1, "valid", zx_boolean(valid == 1));
      }
    }
  }

done:
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  if (message) {
    OPENSSL_cleanse(message, message_length);
    free(message);
  }
  OPENSSL_cleanse(seed, sizeof seed);
  return result.type == ZX_VOID ? failure(r, error) : result;
}

static ZxValue generate(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  return operate(r, GENERATE, args, count);
}

static ZxValue public_key(ZxRuntime *r, ZxValue self, const ZxValue *args,
                          size_t count) {
  (void)self;
  return operate(r, PUBLIC, args, count);
}

static ZxValue sign(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  return operate(r, SIGN, args, count);
}

static ZxValue verify(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  return operate(r, VERIFY, args, count);
}

void zx_ed25519_register(ZxRuntime *r, void *platform) {
  (void)platform;
  zx_register_native(r, "ed25519.generate", generate);
  zx_register_native(r, "ed25519.publicKey", public_key);
  zx_register_native(r, "ed25519.sign", sign);
  zx_register_native(r, "ed25519.verify", verify);
}
