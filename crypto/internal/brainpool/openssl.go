//go:build cgo && (bigfoot_openssl || (linux && amd64))

package brainpool

/*
#cgo LDFLAGS: -lcrypto
#include <string.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/bn.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#if OPENSSL_VERSION_MAJOR != 3
#error This backend requires OpenSSL 3
#endif

// Borrow no process-default provider or user configuration. Each operation
// releases the keys before unloading the explicitly selected software provider.
typedef struct {
    OSSL_LIB_CTX *lib;
    OSSL_PROVIDER *provider;
} bp_context;

static int bp_start(bp_context *ctx) {
    ctx->lib = OSSL_LIB_CTX_new();
    if (ctx->lib == NULL) {
        ERR_clear_error();
        return 0;
    }
    ctx->provider = OSSL_PROVIDER_load(ctx->lib, "default");
    if (ctx->provider == NULL) {
        OSSL_LIB_CTX_free(ctx->lib);
        ERR_clear_error();
        return 0;
    }
    return 1;
}

static int bp_finish(bp_context *ctx, int result) {
    int ok = OSSL_PROVIDER_unload(ctx->provider);
    OSSL_LIB_CTX_free(ctx->lib);
    ERR_clear_error();
    return ok == 1 ? result : 0;
}

static const char *bp_group(int bits) {
    return bits == 256 ? "brainpoolP256r1" : "brainpoolP384r1";
}

// The Go boundary has checked all slice lengths and the curve size.
// Calls are synchronous. No handle or borrowed pointer survives a call.
static int bp_generate(int bits, unsigned char *scalar) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(op.lib, "provider=default", "EC", bp_group(bits));
    BIGNUM *d = NULL;
    int ok = key != NULL &&
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1 &&
        BN_bn2binpad(d, scalar, bits/8) == bits/8;
    BN_clear_free(d);
    EVP_PKEY_free(key);
    return bp_finish(&op, ok);
}

static EVP_PKEY *bp_private(OSSL_LIB_CTX *lib, int bits, const unsigned char *der, size_t len) {
    const unsigned char *next = der;
    EVP_PKEY *key = d2i_PrivateKey_ex(EVP_PKEY_EC, NULL, &next, (long)len, lib, "provider=default");
    EVP_PKEY_CTX *ctx = NULL;
    char group[32];
    if (key == NULL || next != der+len ||
        EVP_PKEY_get_group_name(key, group, sizeof(group), NULL) != 1 ||
        strcmp(group,bp_group(bits)) != 0 ||
        (ctx = EVP_PKEY_CTX_new_from_pkey(lib, key, "provider=default")) == NULL ||
        EVP_PKEY_private_check(ctx) != 1 || EVP_PKEY_pairwise_check(ctx) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int bp_derive_public(int bits, const unsigned char *der, size_t len,
                             unsigned char *point) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *key = bp_private(op.lib,bits,der,len);
    size_t size = 1+bits/4, n = 0;
    int ok = key != NULL && EVP_PKEY_get_octet_string_param(key,
        OSSL_PKEY_PARAM_PUB_KEY, point, size, &n) == 1 && n == size;
    EVP_PKEY_free(key);
    return bp_finish(&op, ok);
}

static EVP_PKEY *bp_public(OSSL_LIB_CTX *lib, int bits, unsigned char *point) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(lib, "EC", "provider=default");
    EVP_PKEY_CTX *check = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)bp_group(bits), 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 1+bits/4),
        OSSL_PARAM_construct_end()
    };
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0 ||
        (check = EVP_PKEY_CTX_new_from_pkey(lib, key, "provider=default")) == NULL ||
        EVP_PKEY_public_check(check) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int bp_check(int bits, unsigned char *point) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *pub = bp_public(op.lib,bits, point);
    int ok = pub != NULL;
    EVP_PKEY_free(pub);
    return bp_finish(&op, ok);
}

static int bp_agree(int bits, const unsigned char *der, size_t len,
                    unsigned char *point, unsigned char *out) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *key = bp_private(op.lib,bits,der,len);
    EVP_PKEY *pub = bp_public(op.lib,bits,point);
    EVP_PKEY_CTX *ctx = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(op.lib,key,"provider=default");
    size_t size = bits/8, n = size;
    int ok = ctx != NULL && pub != NULL &&
        EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx,pub) == 1 &&
        EVP_PKEY_derive(ctx,out,&n) == 1 && n == size;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(key);
    return bp_finish(&op, ok);
}

static int bp_sign(int bits, const unsigned char *der, size_t len,
                   const unsigned char *digest, unsigned char *sig, size_t capacity) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *key = bp_private(op.lib,bits,der,len);
    EVP_PKEY_CTX *ctx = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(op.lib,key,"provider=default");
    EVP_MD *md = EVP_MD_fetch(op.lib, bits == 256 ? "SHA256" : "SHA384", "provider=default");
    size_t n = capacity;
    int ok = ctx != NULL && md != NULL && EVP_PKEY_sign_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_signature_md(ctx, md) == 1 &&
        EVP_PKEY_sign(ctx, sig, &n, digest, bits/8) == 1 && n <= capacity;
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return bp_finish(&op, ok ? (int)n : 0);
}

static int bp_verify(int bits, unsigned char *point, const unsigned char *digest,
                     const unsigned char *sig, size_t len) {
    bp_context op;
    if (!bp_start(&op)) return 0;
    EVP_PKEY *key = bp_public(op.lib,bits,point);
    EVP_PKEY_CTX *ctx = key == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(op.lib,key,"provider=default");
    EVP_MD *md = EVP_MD_fetch(op.lib, bits == 256 ? "SHA256" : "SHA384", "provider=default");
    int ok = ctx != NULL && md != NULL && EVP_PKEY_verify_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_signature_md(ctx, md) == 1 &&
        EVP_PKEY_verify(ctx, sig, len, digest, bits/8) == 1;
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return bp_finish(&op, ok);
}
*/
import "C"

// Available reports build support. The OpenSSL provider can still decline
// an individual operation, which always fails closed.
func Available() bool { return true }

func generate(bits int, raw []byte) bool {
	return C.bp_generate(C.int(bits), (*C.uchar)(&raw[0])) == 1
}
func derivePublic(bits int, der, point []byte) bool {
	return C.bp_derive_public(C.int(bits), (*C.uchar)(&der[0]), C.size_t(len(der)), (*C.uchar)(&point[0])) == 1
}
func checkPoint(bits int, point []byte) bool {
	return C.bp_check(C.int(bits), (*C.uchar)(&point[0])) == 1
}
func agree(bits int, der, peer, out []byte) bool {
	return C.bp_agree(C.int(bits), (*C.uchar)(&der[0]), C.size_t(len(der)), (*C.uchar)(&peer[0]), (*C.uchar)(&out[0])) == 1
}
func sign(bits int, der, digest, sig []byte) int {
	return int(C.bp_sign(C.int(bits), (*C.uchar)(&der[0]), C.size_t(len(der)), (*C.uchar)(&digest[0]), (*C.uchar)(&sig[0]), C.size_t(len(sig))))
}
func verify(bits int, point, digest, sig []byte) bool {
	return C.bp_verify(C.int(bits), (*C.uchar)(&point[0]), (*C.uchar)(&digest[0]), (*C.uchar)(&sig[0]), C.size_t(len(sig))) == 1
}
