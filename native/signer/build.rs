//! Links the pinned Cardano libsodium that scripts/headers.sh built.

fn main() {
    println!("cargo:rerun-if-env-changed=MARROW_SODIUM_LIB");
    let dir = std::env::var("MARROW_SODIUM_LIB")
        .expect("MARROW_SODIUM_LIB is not set: build with native/signer/build.sh");
    println!("cargo:rerun-if-changed={dir}/libsodium.a");
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=static=sodium");
}
