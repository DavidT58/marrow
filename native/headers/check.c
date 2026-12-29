/*
 * Public vectors for libmarrow_headers: bash scripts/headers.sh check
 *
 * BLAKE2b-512("abc"): RFC 7693 appendix A. The other digests: CPython
 * hashlib.blake2b, an independent implementation.
 * Ed25519: RFC 8032 section 7.1, TEST 1 to 3.
 * VRF draft 03: draft-irtf-cfrg-vrf-03 appendix A.4, as test/default/vrf_03.c
 * and vrf_03.exp of the pinned libsodium.
 * Sum6KES: input-output-hk/kes 57d2f944 tests/data, made by the Cardano Haskell
 * implementation from a published test seed: key6Sig.bin (period 0),
 * key6Sig5.bin (period 5), message "test message". The verification key is
 * BLAKE2b-256 of the last 64 bytes of key6.bin (the two top public keys).
 *
 * Allocate the C caller's buffers at their exact sizes. The sanitizer build
 * checks this caller, not the prebuilt Rust and libsodium objects.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "marrow_headers.h"

typedef struct {
    uint8_t *data;
    size_t len;
} buf;

static int checks, failures;

static void expect(const char *what, int got, int want) {
    checks++;
    if (got != want) {
        failures++;
        fprintf(stderr, "FAIL %s: got %d, want %d\n", what, got, want);
    }
}

static uint8_t *alloc(size_t len) {
    uint8_t *data = malloc(len);
    if (!data) {
        perror("malloc");
        exit(2);
    }
    return data;
}

/* An empty buffer is a null pointer, the strictest form of "no bytes". */
static buf hex(const char *text) {
    buf out = {NULL, strlen(text) / 2};
    if (out.len == 0)
        return out;
    out.data = alloc(out.len);
    for (size_t i = 0; i < out.len; i++) {
        unsigned value;
        if (sscanf(text + 2 * i, "%2x", &value) != 1) {
            fprintf(stderr, "bad hex\n");
            exit(2);
        }
        out.data[i] = (uint8_t)value;
    }
    return out;
}

static buf text(const char *s) {
    buf out = {NULL, strlen(s)};
    out.data = alloc(out.len);
    memcpy(out.data, s, out.len);
    return out;
}

static buf copy(buf in) {
    buf out = {alloc(in.len), in.len};
    memcpy(out.data, in.data, in.len);
    return out;
}

/* A copy with one bit of byte `at` flipped. */
static buf flipped(buf in, size_t at) {
    buf out = copy(in);
    out.data[at] ^= 1;
    return out;
}

static void blake2b_is(const char *what, buf message, const char *digest_hex) {
    buf want = hex(digest_hex);
    uint8_t *out = alloc(want.len);
    int status = marrow_blake2b(message.data, message.len, out, want.len);
    expect(what, status, 1);
    expect(what, status == 1 && memcmp(out, want.data, want.len) == 0, 1);
    free(out);
    free(want.data);
}

static void check_blake2b(void) {
    buf empty = hex("");
    buf abc = text("abc");
    blake2b_is("blake2b-224 empty", empty,
               "836cc68931c2e4e3e838602eca1902591d216837bafddfe6f0c8cb07");
    blake2b_is("blake2b-256 empty", empty,
               "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
    blake2b_is("blake2b-512 abc (RFC 7693)", abc,
               "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
               "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");

    uint8_t out[65];
    expect("blake2b out_len 15", marrow_blake2b(abc.data, abc.len, out, 15), -1);
    expect("blake2b out_len 65", marrow_blake2b(abc.data, abc.len, out, 65), -1);
    expect("blake2b null out", marrow_blake2b(abc.data, abc.len, NULL, 32), -1);
    expect("blake2b null message", marrow_blake2b(NULL, 1, out, 32), -1);
    expect("blake2b unrepresentable input length",
           marrow_blake2b(abc.data, SIZE_MAX, out, 32), -1);
    free(abc.data);
}

static int ed25519(buf key, buf sig, buf msg) {
    return marrow_ed25519_verify(key.data, key.len, sig.data, sig.len, msg.data,
                                 msg.len);
}

static void check_ed25519(void) {
    static const char *const vectors[][3] = {
        {"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
        {"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
         "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
        {"fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
         "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
         "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
    };
    for (size_t i = 0; i < 3; i++) {
        buf key = hex(vectors[i][0]), msg = hex(vectors[i][1]),
            sig = hex(vectors[i][2]);
        expect("ed25519 valid", ed25519(key, sig, msg), 1);
        buf bad_sig = flipped(sig, 0), bad_s = flipped(sig, 32),
            bad_key = flipped(key, 0), longer = text("x");
        expect("ed25519 changed R", ed25519(key, bad_sig, msg), 0);
        expect("ed25519 changed s", ed25519(key, bad_s, msg), 0);
        expect("ed25519 changed key", ed25519(bad_key, sig, msg), 0);
        expect("ed25519 changed message", ed25519(key, sig, longer), 0);
        buf short_key = {key.data, 31}, short_sig = {sig.data, 63};
        expect("ed25519 short key", ed25519(short_key, sig, msg), -1);
        expect("ed25519 short signature", ed25519(key, short_sig, msg), -1);
        free(key.data), free(msg.data), free(sig.data), free(bad_sig.data),
            free(bad_s.data), free(bad_key.data), free(longer.data);
    }
}

static int vrf(buf key, buf proof, buf msg, buf output) {
    return marrow_vrf_verify(key.data, key.len, proof.data, proof.len, msg.data,
                             msg.len, output.data, output.len);
}

static void check_vrf(void) {
    static const char *const vectors[][4] = {
        {"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "b6b4699f87d56126c9117a7da55bd0085246f4c56dbc95d20172612e9d38e8d7"
         "ca65e573a126ed88d4e30a46f80a666854d675cf3ba81de0de043c3774f06156"
         "0f55edc256a787afe701677c0f602900",
         "5b49b554d05c0cd5a5325376b3387de59d924fd1e13ded44648ab33c21349a60"
         "3f25b84ec5ed887995b33da5e3bfcb87cd2f64521c4c62cf825cffabbe5d31cc"},
        {"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "ae5b66bdf04b4c010bfe32b2fc126ead2107b697634f6f7337b9bff8785ee111"
         "200095ece87dde4dbe87343f6df3b107d91798c8a7eb1245d3bb9c5aafb09335"
         "8c13e6ae1111a55717e895fd15f99f07",
         "94f4487e1b2fec954309ef1289ecb2e15043a2461ecc7b2ae7d4470607ef82eb"
         "1cfa97d84991fe4a7bfdfd715606bc27e2967a6c557cfb5875879b671740b7d8"},
        {"fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
         "af82",
         "dfa2cba34b611cc8c833a6ea83b8eb1bb5e2ef2dd1b0c481bc42ff36ae7847f6"
         "ab52b976cfd5def172fa412defde270c8b8bdfbaae1c7ece17d9833b1bcf3106"
         "4fff78ef493f820055b561ece45e1009",
         "2031837f582cd17a9af9e0c7ef5a6540e3453ed894b62c293686ca3c1e319dde"
         "9d0aa489a4b59a9594fc2328bc3deff3c8a0929a369a72b1180a596e016b5ded"},
    };
    for (size_t i = 0; i < 3; i++) {
        buf key = hex(vectors[i][0]), msg = hex(vectors[i][1]),
            proof = hex(vectors[i][2]), output = hex(vectors[i][3]);
        expect("vrf valid", vrf(key, proof, msg, output), 1);
        buf bad_gamma = flipped(proof, 0), bad_c = flipped(proof, 32),
            bad_s = flipped(proof, 48), bad_output = flipped(output, 0),
            bad_key = flipped(key, 0), longer = text("x");
        expect("vrf changed gamma", vrf(key, bad_gamma, msg, output), 0);
        expect("vrf changed c", vrf(key, bad_c, msg, output), 0);
        expect("vrf changed s", vrf(key, bad_s, msg, output), 0);
        expect("vrf changed output", vrf(key, proof, msg, bad_output), 0);
        expect("vrf changed key", vrf(bad_key, proof, msg, output), 0);
        expect("vrf changed message", vrf(key, proof, longer, output), 0);
        buf short_proof = {proof.data, 79}, short_output = {output.data, 63};
        expect("vrf short proof", vrf(key, short_proof, msg, output), -1);
        expect("vrf short output", vrf(key, proof, msg, short_output), -1);
        free(key.data), free(msg.data), free(proof.data), free(output.data),
            free(bad_gamma.data), free(bad_c.data), free(bad_s.data),
            free(bad_output.data), free(bad_key.data), free(longer.data);
    }
}

static int kes(buf key, uint64_t period, buf sig, buf msg) {
    return marrow_kes_verify(key.data, key.len, period, sig.data, sig.len,
                             msg.data, msg.len);
}

static void check_kes(void) {
    static const char top_keys[] =
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
    static const char root[] =
        "9b527f5907bd9ba20956d5b1db91d679b666b0c7e4c3a336eb6165ac58f99501";
    static const char sig0_hex[] =
        "bfc5aacd9410f03b877630578c1779db6388fa1441553408f2bc7347ffdd9885"
        "f512e10b92a735935dd9fc631f2a598009770eab72a6926aea089ab6e8a11d07"
        "1bf4bacb1be6ac5ff6a2ba1f9a3a8332425e09c2018b9da013c9b46ae1a4b690"
        "f9324acf6b44db26de96dd82e258a0b19f812a1813284955e63fdbb4c8ecf971"
        "a0448a6a090bbf65c1052e3995b5ee749626ab5a2484f7d767e75e2da828af97"
        "e326e7889f40372c9bf7c422ce4f039de181e5354d26abbd82c8cae63e66ed43"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";
    static const char sig5_hex[] =
        "b639087e56dbdfcae8ebda18dabd7775987439b96e694282656d95ccd9c31211"
        "d6eccbcba0124ee6989c92ba4f42b527b3b30926db49fdfdbc9a740058b9b703"
        "a883cc98300eedfe34f2ba1fb4469cd17a583148d88966c912c3688664c4763d"
        "2f02a20af2b53a534eb90a6c939d22be18f72190100d8cad89d1959cef516e71"
        "ac6c5803c8f822072548bfa5e7245474c056a6a610a1ac389e4a12fc788e65a9"
        "ea3d8ad90313fa5749b566f8787552b970bbe9d98d4870839fbe681b68fd1d9c"
        "68c6febced18af77a204d79b570bc425f9f3b1f68c369f8270a9ce97ab124e6e"
        "1ce29b709e4e4512a9db6bb7f8517c7c4c9b3aa0cbb516a128213b53c237172c"
        "ef212dd8e22cfa42d3a6048250603c7f743d15886fb60ff22407a37b1a66311c"
        "97480108d12e8c8c278afcb368e61a57df16e94594246f9f3edbc4c4461ac662"
        "dfce87cddaeda4f313f5b91fe4e8dc13fb889d42bf04ca64cbeca3e5e71ab683"
        "41f2ea1e2f71a5bffd9756aefc230f1aad4381072bac475611ff3d64f9a6cfb5"
        "0b318353c6c6ffc2b27907bb5118f52d9b6031e4f6e69d62d208553e35c099a9"
        "4c1665a7ebaccd3378175bc5490d9d5b414d66f1565909492ed415cbf6d7a35e";

    buf pair = hex(top_keys), key = hex(root), sig0 = hex(sig0_hex),
        sig5 = hex(sig5_hex), msg = text("test message");
    blake2b_is("kes root key", pair, root);

    expect("kes period 0", kes(key, 0, sig0, msg), 1);
    expect("kes period 5", kes(key, 5, sig5, msg), 1);
    buf other = text("test messagf"), bad_leaf = flipped(sig0, 0),
        bad_path = flipped(sig0, 64), bad_key = flipped(key, 0);
    expect("kes changed message", kes(key, 0, sig0, other), 0);
    expect("kes period 1 for 0", kes(key, 1, sig0, msg), 0);
    expect("kes period 4 for 5", kes(key, 4, sig5, msg), 0);
    expect("kes period 37 for 5", kes(key, 37, sig5, msg), 0);
    expect("kes changed leaf signature", kes(key, 0, bad_leaf, msg), 0);
    expect("kes changed path key", kes(key, 0, bad_path, msg), 0);
    expect("kes changed root key", kes(bad_key, 0, sig0, msg), 0);
    expect("kes period 64", kes(key, 64, sig0, msg), -1);
    buf short_sig = {sig0.data, 447}, short_key = {key.data, 31};
    expect("kes short signature", kes(key, 0, short_sig, msg), -1);
    expect("kes short key", kes(short_key, 0, sig0, msg), -1);

    free(pair.data), free(key.data), free(sig0.data), free(sig5.data),
        free(msg.data), free(other.data), free(bad_leaf.data),
        free(bad_path.data), free(bad_key.data);
}

int main(void) {
    check_blake2b();
    check_ed25519();
    check_vrf();
    check_kes();
    printf("libmarrow_headers: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
