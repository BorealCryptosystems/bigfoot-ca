//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

/*
#include <stdlib.h>
#include <string.h>

// OASIS PKCS #11 v3.2, CK_SIGN_ADDITIONAL_CONTEXT ABI. These local
// declarations describe the three fields used by CKM_ML_DSA; no third-party
// header or implementation is copied into this project.
#ifdef _WIN32
#pragma pack(push, 1)
#endif
typedef struct {
	unsigned long hedgeVariant;
	unsigned char *pContext;
	unsigned long ulContextLen;
} bigfoot_sign_context;
#ifdef _WIN32
#pragma pack(pop)
#endif

static void bigfoot_context_parameter(unsigned char *out,
	unsigned char *context, unsigned long contextLen) {
	bigfoot_sign_context parameter;
	memset(&parameter, 0, sizeof(parameter));
	parameter.hedgeVariant = 0; // CKH_HEDGE_PREFERRED
	parameter.pContext = context;
	parameter.ulContextLen = contextLen;
	memcpy(out, &parameter, sizeof(parameter));
}
*/
import "C"

import (
	"errors"
	"unsafe"

	"github.com/miekg/pkcs11"
)

// mlDSAContextMechanism owns a C allocation until release. The mechanism
// bytes contain a pointer into that allocation, so callers must release it
// after Sign, including when SignInit fails. miekg/pkcs11 copies the outer
// structure into its C arena for SignInit; the referenced context stays live.
func mlDSAContextMechanism(context string) (*pkcs11.Mechanism, func(), error) {
	if len(context) == 0 || len(context) > 255 {
		return nil, nil, errors.New("ML-DSA context length is invalid")
	}
	buffer := C.CBytes([]byte(context))
	if buffer == nil {
		return nil, nil, errors.New("cannot allocate PKCS #11 context")
	}
	encoded := make([]byte, C.sizeof_bigfoot_sign_context)
	C.bigfoot_context_parameter(
		(*C.uchar)(unsafe.Pointer(&encoded[0])),
		(*C.uchar)(buffer), C.ulong(len(context)),
	)
	release := func() {
		C.free(buffer)
	}
	return pkcs11.NewMechanism(mechanismMLDSA, encoded), release, nil
}
