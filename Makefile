SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export MARROW_CACHE ?= $(HOME)/.cache/marrow/m0
export PYTHONDONTWRITEBYTECODE := 1
export CC := clang

# Only fetch and the optional reference capture use external services.
.PHONY: fetch build m0 reference
fetch:
	bash scripts/toolchain.sh
	source "$$MARROW_CACHE/env"; blood pkg fetch
	source "$$MARROW_CACHE/env"; bash scripts/headers.sh fetch
	source "$$MARROW_CACHE/env"; bash scripts/plutus.sh fetch
	source "$$MARROW_CACHE/env"; bash scripts/profiles.sh fetch

build:
	tools/isolate/isolate.py offline -- bash scripts/build.sh build

m0:
	tools/isolate/isolate.py offline -- bash scripts/build.sh m0

reference:
	source "$$MARROW_CACHE/env"; bash scripts/profiles.sh reference
	python3 tools/reference/reference.py --fetch
