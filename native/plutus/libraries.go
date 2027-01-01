package main

// The C libraries of the reference node in place of the Go code of plutigo, which is several
// times slower for them: libsecp256k1 for the secp256k1 signatures and blst for hashing to G2.
// scripts/plutus.sh pins both sources.

/*
#cgo CFLAGS: -I${SRCDIR}/.secp256k1 -I${SRCDIR}/.secp256k1/include
#cgo CFLAGS: -DECMULT_WINDOW_SIZE=15 -DECMULT_GEN_PREC_BITS=4
#cgo CFLAGS: -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1
#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>

static secp256k1_context *marrow_secp256k1;

static void marrow_secp256k1_init(void) {
    marrow_secp256k1 = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
}

// -1: the key or the signature does not parse. Otherwise 1 if the signature holds.
static int marrow_ecdsa(const unsigned char *key, const unsigned char *digest, const unsigned char *signature) {
    secp256k1_pubkey public_key;
    secp256k1_ecdsa_signature parsed;
    if (!secp256k1_ec_pubkey_parse(marrow_secp256k1, &public_key, key, 33) ||
        !secp256k1_ecdsa_signature_parse_compact(marrow_secp256k1, &parsed, signature))
        return -1;
    return secp256k1_ecdsa_verify(marrow_secp256k1, &parsed, digest, &public_key);
}

static int marrow_schnorr(const unsigned char *key, const unsigned char *message, size_t length,
                          const unsigned char *signature) {
    secp256k1_xonly_pubkey public_key;
    if (!secp256k1_xonly_pubkey_parse(marrow_secp256k1, &public_key, key))
        return -1;
    return secp256k1_schnorrsig_verify(marrow_secp256k1, signature, message, length, &public_key);
}
*/
import "C"

import (
	"unsafe"

	"github.com/blinklabs-io/plutigo/cek"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blst "github.com/supranational/blst/bindings/go"
)

func init() {
	C.marrow_secp256k1_init()
	cek.Libraries.VerifyECDSA = verifyECDSA
	cek.Libraries.VerifySchnorr = verifySchnorr
	cek.Libraries.HashToG2 = hashToG2
	cek.Libraries.ValidUTF8 = validUTF8
}

func bytesPointer(b []byte) *C.uchar { return (*C.uchar)(unsafe.SliceData(b)) }

func verifyECDSA(key, digest, signature []byte) (valid, ok bool) {
	result := C.marrow_ecdsa(bytesPointer(key), bytesPointer(digest), bytesPointer(signature))
	return result == 1, result >= 0
}

func verifySchnorr(key, message, signature []byte) (valid, ok bool) {
	if len(key) != 32 {
		return false, false
	}
	result := C.marrow_schnorr(bytesPointer(key), bytesPointer(message), C.size_t(len(message)), bytesPointer(signature))
	return result == 1, result >= 0
}

// hashToG2 reads the uncompressed form of blst: c1 and c0 of x, then of y, each 48 bytes.
func hashToG2(message, tag []byte) bls.G2Affine {
	raw := blst.HashToG2(message, tag).ToAffine().Serialize()
	var point bls.G2Affine
	if raw[0]&0x40 == 0 { // else the point at infinity, which is the zero value
		point.X.A1.SetBytes(raw[0:48])
		point.X.A0.SetBytes(raw[48:96])
		point.Y.A1.SetBytes(raw[96:144])
		point.Y.A0.SetBytes(raw[144:192])
	}
	return point
}
