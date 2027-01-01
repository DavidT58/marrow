package main

// decodeUtf8 costs little for its input, so it needs a validator as fast as the simdutf that the
// reference uses: the lookup4 algorithm of Keiser and Lemire, "Validating UTF-8 in less than one
// instruction per byte", with AVX2, which every node host has (x86-64-v3).

/*
#include <immintrin.h>
#include <stdint.h>
#include <string.h>

#define AVX2 __attribute__((target("avx2")))

// The errors that a pair of bytes can show, one bit for each.
enum {
    TOO_SHORT = 1 << 0,  // a lead byte, then no continuation
    TOO_LONG = 1 << 1,   // ASCII, then a continuation
    OVERLONG_3 = 1 << 2, // 1110_0000 100_____
    TOO_LARGE = 1 << 3,  // above U+10FFFF, second byte 1001____ or 101_____
    SURROGATE = 1 << 4,  // 1110_1101 101_____
    OVERLONG_2 = 1 << 5, // 1100_000_ 10______
    TOO_LARGE_1000 = 1 << 6, // above U+10FFFF, second byte 1000____
    OVERLONG_4 = 1 << 6,     // 1111_0000 1000____
    TWO_CONTS = 1 << 7,      // a continuation, then a continuation
    CARRY = TOO_SHORT | TOO_LONG | TWO_CONTS,
};

AVX2 static inline __m256i table(char a0, char a1, char a2, char a3, char a4, char a5, char a6, char a7,
                                 char a8, char a9, char a10, char a11, char a12, char a13, char a14, char a15) {
    return _mm256_setr_epi8(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,
                            a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15);
}

AVX2 static inline __m256i high_nibbles(__m256i v) {
    return _mm256_and_si256(_mm256_srli_epi16(v, 4), _mm256_set1_epi8(0x0F));
}

// The errors of the 32 bytes of input, given the 32 bytes before them.
AVX2 static inline __m256i check_block(__m256i input, __m256i previous) {
    __m256i shifted = _mm256_permute2x128_si256(previous, input, 0x21);
    __m256i prev1 = _mm256_alignr_epi8(input, shifted, 15);
    __m256i prev2 = _mm256_alignr_epi8(input, shifted, 14);
    __m256i prev3 = _mm256_alignr_epi8(input, shifted, 13);
    __m256i byte1_high = _mm256_shuffle_epi8(
        table(TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG,
              (char)TWO_CONTS, (char)TWO_CONTS, (char)TWO_CONTS, (char)TWO_CONTS, TOO_SHORT | OVERLONG_2,
              TOO_SHORT, TOO_SHORT | OVERLONG_3 | SURROGATE,
              TOO_SHORT | TOO_LARGE | TOO_LARGE_1000 | OVERLONG_4),
        high_nibbles(prev1));
    __m256i byte1_low = _mm256_shuffle_epi8(
        table((char)(CARRY | OVERLONG_3 | OVERLONG_2 | OVERLONG_4), (char)(CARRY | OVERLONG_2), (char)CARRY,
              (char)CARRY, (char)(CARRY | TOO_LARGE), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000),
              (char)(CARRY | TOO_LARGE | TOO_LARGE_1000), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000),
              (char)(CARRY | TOO_LARGE | TOO_LARGE_1000), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000),
              (char)(CARRY | TOO_LARGE | TOO_LARGE_1000), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000),
              (char)(CARRY | TOO_LARGE | TOO_LARGE_1000), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000 | SURROGATE),
              (char)(CARRY | TOO_LARGE | TOO_LARGE_1000), (char)(CARRY | TOO_LARGE | TOO_LARGE_1000)),
        _mm256_and_si256(prev1, _mm256_set1_epi8(0x0F)));
    __m256i byte2_high = _mm256_shuffle_epi8(
        table(TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT,
              (char)(TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE_1000 | OVERLONG_4),
              (char)(TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE),
              (char)(TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE),
              (char)(TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE),
              TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT),
        high_nibbles(input));
    __m256i special = _mm256_and_si256(_mm256_and_si256(byte1_high, byte1_low), byte2_high);
    // The third byte of a three or four byte sequence and the fourth of a four byte one must be
    // continuations: there, TWO_CONTS is expected.
    __m256i third = _mm256_subs_epu8(prev2, _mm256_set1_epi8((char)(0xE0 - 0x80)));
    __m256i fourth = _mm256_subs_epu8(prev3, _mm256_set1_epi8((char)(0xF0 - 0x80)));
    __m256i expected = _mm256_and_si256(_mm256_or_si256(third, fourth), _mm256_set1_epi8((char)0x80));
    return _mm256_xor_si256(expected, special);
}

// Non-zero where the input ends inside a sequence.
AVX2 static inline __m256i incomplete(__m256i input) {
    __m256i limit = _mm256_setr_epi8(
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, (char)(0xF0 - 1), (char)(0xE0 - 1), (char)(0xC0 - 1));
    return _mm256_subs_epu8(input, limit);
}

AVX2 static int marrow_valid_utf8(const unsigned char *data, size_t length) {
    __m256i error = _mm256_setzero_si256(), previous = _mm256_setzero_si256();
    __m256i unfinished = _mm256_setzero_si256();
    size_t at = 0;
    for (;; at += 32) {
        __m256i input;
        if (at + 32 <= length) {
            input = _mm256_loadu_si256((const __m256i *)(data + at));
        } else if (at < length) {
            unsigned char tail[32] = {0}; // zero bytes end any sequence
            memcpy(tail, data + at, length - at);
            input = _mm256_loadu_si256((const __m256i *)tail);
        } else {
            break;
        }
        if (_mm256_movemask_epi8(input) == 0) {
            error = _mm256_or_si256(error, unfinished); // ASCII
        } else {
            error = _mm256_or_si256(error, check_block(input, previous));
            unfinished = incomplete(input);
        }
        previous = input;
    }
    error = _mm256_or_si256(error, unfinished);
    return _mm256_testz_si256(error, error);
}
*/
import "C"

import "unsafe"

func validUTF8(b []byte) bool {
	return C.marrow_valid_utf8((*C.uchar)(unsafe.SliceData(b)), C.size_t(len(b))) != 0
}
