SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export MARROW_CACHE ?= $(HOME)/.cache/marrow/m0
export PYTHONDONTWRITEBYTECODE := 1
export CC := clang

# Only fetch and the optional reference capture use external services.
.PHONY: fetch build signer m0 m1 check reference bundle image
fetch:
	bash scripts/toolchain.sh
	source "$$MARROW_CACHE/env"; blood pkg fetch
	source "$$MARROW_CACHE/env"; bash scripts/headers.sh fetch
	source "$$MARROW_CACHE/env"; bash scripts/plutus.sh fetch
	source "$$MARROW_CACHE/env"; bash native/signer/build.sh fetch
	source "$$MARROW_CACHE/env"; bash scripts/profiles.sh fetch
	source "$$MARROW_CACHE/env"; python3 tools/release/bundle.py fetch
	source "$$MARROW_CACHE/env"; python3 tools/image/image.py fetch

build signer m0 m1 check:
	tools/isolate/isolate.py offline -- bash scripts/build.sh $@

bundle: build
	tools/isolate/isolate.py offline -- bash -c 'source "$$MARROW_CACHE/env"; exec python3 tools/release/bundle.py build'
	python3 tools/release/smoke.py .build/bundle/*.tar.gz

image: bundle
	tools/isolate/isolate.py offline -- bash -c 'source "$$MARROW_CACHE/env"; exec python3 tools/image/image.py build'
	python3 tools/image/smoke.py

reference:
	source "$$MARROW_CACHE/env"; bash scripts/profiles.sh reference
	python3 tools/reference/reference.py --fetch
