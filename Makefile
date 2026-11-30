# Stoa's developer commands.
#
# CI runs `make check`, and so should you. Each target runs the same commands
# in every package, and stops at the first one that fails.

# Every package, found by its gleam.toml, so a new package is in every
# target. Each one builds its own dependencies, so the order does not matter.
PACKAGES := $(patsubst packages/%/gleam.toml,%,$(wildcard packages/*/gleam.toml))

# An empty list would make every target pass without checking anything.
ifeq ($(strip $(PACKAGES)),)
$(error no packages found: run make from the root of the repository)
endif

.DEFAULT_GOAL := help

# ---------------------------------------------------------------- checking

.PHONY: check
check: fmt-check build test lint doc-check ## Run every check: format, build, tests, lint and docs

.PHONY: check-%
check-%: ## Run every check for one package, such as make check-bolt11
	@test -f packages/$*/gleam.toml || { echo "there is no package $*"; exit 1; }
	@cd packages/$* && gleam format --check src test
	@cd packages/$* && gleam build --warnings-as-errors
	@cd packages/$* && gleam test
	@scripts/lint.sh packages/$*/src
	@scripts/doc_check.sh

# ---------------------------------------------------------------- each check

.PHONY: build
build: ## Build every package with no warnings
	@set -e; for p in $(PACKAGES); do \
		echo "==> build $$p"; \
		(cd packages/$$p && gleam build --warnings-as-errors); \
	done

.PHONY: test
test: ## Run every package's tests
	@set -e; for p in $(PACKAGES); do \
		echo "==> test $$p"; \
		(cd packages/$$p && gleam test); \
	done

.PHONY: lint
lint: ## Run Stoa's own lint rules (see packages/lint/CLAUDE.md)
	@scripts/lint.sh

.PHONY: doc-check
doc-check: ## Check each package's CLAUDE.md and AGENTS.md, and the citations in docs/
	@scripts/doc_check.sh

# ---------------------------------------------------------------- formatting

.PHONY: fmt
fmt: ## Format every package's sources
	@set -e; for p in $(PACKAGES); do \
		(cd packages/$$p && gleam format src test); \
	done

.PHONY: fmt-check
fmt-check: ## Check that every package's sources are formatted
	@set -e; for p in $(PACKAGES); do \
		echo "==> fmt-check $$p"; \
		(cd packages/$$p && gleam format --check src test); \
	done

# ---------------------------------------------------------------- other

.PHONY: clean
clean: ## Delete every package's build directory
	@for p in $(PACKAGES); do rm -rf "packages/$$p/build"; done

.PHONY: help
help: ## List these commands
	@grep -hE '^[a-zA-Z0-9_%-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'
