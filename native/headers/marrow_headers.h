/*
 * libmarrow_headers: primitive checks for Cardano block headers.
 *
 * Every function returns 1 (valid, or success), 0 (invalid) or -1 (bad input
 * or internal error). Wrong buffer lengths are bad input. A null pointer is
 * valid only for length 0. The library keeps no pointer after a call returns
 * and every function is thread-safe.
 *
 * A valid primitive is not a valid header. The caller still checks the signed
 * bytes, the operational certificate, the KES period and the leader value.
 */
#ifndef MARROW_HEADERS_H
#define MARROW_HEADERS_H

#include <stddef.h>
#include <stdint.h>

/* Praos VRF, IETF draft 03 (Cardano libsodium). key: 32 bytes, proof: 80,
 * expected_output: 64. Returns 1 only if the proof verifies and its output
 * equals expected_output. */
int32_t marrow_vrf_verify(const uint8_t *key, size_t key_len,
                          const uint8_t *proof, size_t proof_len,
                          const uint8_t *message, size_t message_len,
                          const uint8_t *expected_output,
                          size_t expected_output_len);

/* Non-compact Sum6KES (Ed25519, BLAKE2b-256). key: 32 bytes, signature: 448,
 * period: 0 to 63 (the offset from the operational certificate start). A period
 * of 64 or more is bad input. */
int32_t marrow_kes_verify(const uint8_t *key, size_t key_len, uint64_t period,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *message, size_t message_len);

/* Ed25519 as Cardano libsodium verifies it. key: 32 bytes, signature: 64. */
int32_t marrow_ed25519_verify(const uint8_t *key, size_t key_len,
                              const uint8_t *signature, size_t signature_len,
                              const uint8_t *message, size_t message_len);

/* Unkeyed BLAKE2b. out_len selects the digest: 16 to 64 bytes (Cardano uses
 * 28 and 32). out must not overlap message. Returns 1 or -1. */
int32_t marrow_blake2b(const uint8_t *message, size_t message_len,
                       uint8_t *out, size_t out_len);

/* FIPS 202 SHA3-256 for Byron address roots. out_len must equal 32. */
int32_t marrow_sha3_256(const uint8_t *message, size_t message_len,
                        uint8_t *out, size_t out_len);

#endif
