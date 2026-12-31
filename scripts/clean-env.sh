# Sourced by the build scripts, after $MARROW_CACHE/env. The bytes of a build must not depend on
# the builder: no compiler setting of the calling shell applies, and Cargo has a folder of its own
# inside MARROW_CACHE, so that ~/.cargo does not apply either.
: "${MARROW_TOOLCHAIN:?source \$MARROW_CACHE/env first}"

unset CFLAGS CXXFLAGS CPPFLAGS LDFLAGS LIBS LD_RUN_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH \
    COMPILER_PATH GCC_EXEC_PREFIX CCC_OVERRIDE_OPTIONS SOURCE_DATE_EPOCH CONFIG_SITE MAKEFLAGS MFLAGS
for name in "${!BLOOD_@}" "${!CARGO_@}" "${!CGO_@}" "${!GO@}" "${!RUST@}"; do
    case $name in
        # Where to fetch from, and how much to do at once.
        CARGO_HTTP_* | CARGO_NET_* | CARGO_BUILD_JOBS | GOMAXPROCS | GOTOOLCHAIN) ;;
        # What $MARROW_CACHE/env sets, and settings of tests.
        BLOOD_CC | BLOOD_DB | BLOOD_JOBS | BLOOD_OFFLINE | BLOOD_THREADS | BLOOD_TOOLCHAIN_AUTO) ;;
        BLOOD_TEST_* | BLOOD_NO_VERDICT_CACHE) ;;
        *) unset "$name" ;;
    esac
done

export CC=clang CARGO_HOME=$MARROW_CACHE/cargo
# The pinned headers and libraries only.
export CPATH=$MARROW_TOOLCHAIN/usr/include
export LIBRARY_PATH=$MARROW_TOOLCHAIN/usr/lib/x86_64-linux-gnu
export LD_LIBRARY_PATH=$LIBRARY_PATH
