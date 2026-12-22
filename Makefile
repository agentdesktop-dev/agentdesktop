IMAGE ?= agentdesktop-controller:dev
BUILD_PROFILE ?= release

.PHONY: build install test check lint deny frontend frontend-check desktop desktop-check format gen generate-schema docker e2e-enrollment clean

build: frontend
	cargo build --workspace

install: frontend
	cargo install --path crates/agentdesktop --locked --force
	cargo install --path crates/controller --locked --force

test: frontend
	cargo test --workspace

check: lint frontend-check

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

deny:
	cargo deny --locked check

frontend:
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm build

frontend-check:
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm check

desktop:
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm --filter @agentdesktop/desktop-web build
	cargo build -p agentdesktop

desktop-check:
	cd frontend && pnpm install --frozen-lockfile
	cd frontend && pnpm --filter @agentdesktop/desktop-web build
	cargo check -p agentdesktop

format:
	cargo fmt --all
	cd frontend && pnpm format

gen: generate-schema format
	@:

generate-schema:
	cargo xtask schema

# The image has no .git, so pass the build info in. Each is empty when git is unavailable.
# The describe string sets only the displayed version; daemon comparisons keep the Cargo version.
DOCKER_DESCRIBE = $(shell git describe --tags --match 'v*' --long --abbrev=7 2>/dev/null | sed 's/^v//')
DOCKER_SOURCE_COMMIT = $(shell git rev-parse HEAD 2>/dev/null)
DOCKER_SOURCE_DATE = $(shell git log -1 --format=%cs 2>/dev/null)

docker:
	docker build --build-arg BUILD_PROFILE=$(BUILD_PROFILE) \
		--build-arg AGENTDESKTOP_DESCRIBE=$(DOCKER_DESCRIBE) \
		--build-arg AGENTDESKTOP_SOURCE_COMMIT=$(DOCKER_SOURCE_COMMIT) \
		--build-arg AGENTDESKTOP_SOURCE_DATE=$(DOCKER_SOURCE_DATE) \
		--tag $(IMAGE) .

e2e-enrollment:
	BUILD_PROFILE=$(BUILD_PROFILE) examples/enrollment/e2e.sh

clean:
	cargo clean
	rm -rf frontend/controller/dist
	rm -rf frontend/controller/storybook-static
	rm -rf frontend/desktop/dist
	rm -rf frontend/desktop/storybook-static
