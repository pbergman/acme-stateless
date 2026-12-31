SHELL := /bin/bash
BIN ?= ./bin/acme-stateless
HTTP01_SRC ?= ./testdata/http01.go
PEBBLE_PKG ?= github.com/letsencrypt/pebble/v2/cmd/pebble@latest
BIN_MYSQL ?= ./bin/acme-stateless-mysql
CONTAINER_RUNTIME ?= $(shell command -v docker 2>/dev/null || command -v podman 2>/dev/null)
MYSQL_IMAGE ?= mariadb:11
MYSQL_DSN ?=
NFPM_PKG ?= github.com/goreleaser/nfpm/v2/cmd/nfpm@latest
PKG_VERSION ?= 0.0.0-dev
PKG_ARCH ?= $(shell go env GOARCH)

.PHONY: build test-accounts test-certificates test-all build-mysql test-mysql package-deb

build-mysql:
	go build -tags mysql -o $(BIN_MYSQL) .

build:
	go build -o $(BIN) .

define start_pebble
	PEBBLE_BIN="$$TMP_DIR/pebble"; \
	PEBBLE_PID=""; \
	GOBIN="$$TMP_DIR" go install "$(PEBBLE_PKG)"; \
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-keyout "$$TMP_DIR/pebble.key" -out "$$TMP_DIR/pebble.crt" \
		-days 1 -nodes -subj "/CN=localhost" \
		-addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null; \
	printf '{\n  "pebble": {\n    "listenAddress": "127.0.0.1:14000",\n    "managementListenAddress": "127.0.0.1:15000",\n    "certificate": "%s/pebble.crt",\n    "privateKey": "%s/pebble.key",\n    "httpPort": 5002,\n    "tlsPort": 5001,\n    "ocspResponderURL": "",\n    "externalAccountBindingRequired": false,\n    "domainBlocklist": []\n  }\n}\n' "$$TMP_DIR" "$$TMP_DIR" > "$$TMP_DIR/pebble-config.json"; \
	PEBBLE_VA_NOSLEEP=1 "$$PEBBLE_BIN" -config "$$TMP_DIR/pebble-config.json" -strict >"$$TMP_DIR/pebble.log" 2>&1 & \
	PEBBLE_PID=$$!; \
	export SSL_CERT_FILE="$$TMP_DIR/pebble.crt"; \
	ready=0; \
	for i in $$(seq 1 30); do \
		if curl -sk https://127.0.0.1:14000/dir >/dev/null 2>&1; then \
			ready=1; \
			break; \
		fi; \
		sleep 0.5; \
	done; \
	if [ "$$ready" -ne 1 ]; then \
		echo "Pebble failed to start; log follows:" >&2; \
		cat "$$TMP_DIR/pebble.log" >&2 || true; \
		exit 1; \
	fi
endef

define step_fn
	step() { \
		if [ -t 1 ] && [ -z "$${NO_COLOR:-}" ]; then \
			printf '\n\033[1;36m==> %s\033[0m\n' "$$1"; \
		else \
			printf '\n==> %s\n' "$$1"; \
		fi; \
	}
endef

test-accounts: build
	@set -euo pipefail; \
	$(call step_fn); \
	TMP_DIR=$$(mktemp -d); \
	PEBBLE_PID=""; \
	cleanup() { \
		if [ -n "$$PEBBLE_PID" ]; then kill "$$PEBBLE_PID" 2>/dev/null || true; fi; \
		wait 2>/dev/null || true; \
		rm -rf "$$TMP_DIR"; \
	}; \
	trap cleanup EXIT; \
	$(call start_pebble); \
	\
	STORAGE="file://$$TMP_DIR/store"; \
	PEBBLE_DIR="https://127.0.0.1:14000/dir"; \
	\
	step "1. Register new Pebble account"; \
	$(BIN) -S "$$STORAGE" -vv account:register \
		--agree-tos \
		-d "$$PEBBLE_DIR" \
		-e "admin@example.com" \
		-t "env=pebble,suite=e2e"; \
	\
	step "2. Inspect stored accounts (table, JSON, template)"; \
	$(BIN) -S "$$STORAGE" account:inspect; \
	$(BIN) -S "$$STORAGE" account:inspect -t "env=pebble" -j; \
	KID=$$($(BIN) -S "$$STORAGE" account:inspect -t "env=pebble" -f '{{.KID}}'); \
	THUMBPRINT=$$($(BIN) -S "$$STORAGE" account:inspect -t "env=pebble" -f '{{.Thumbprint}}'); \
	test -n "$$KID" && test -n "$$THUMBPRINT"; \
	\
	step "3. Export portable account PEM"; \
	$(BIN) -S "$$STORAGE" -vv account:export -k "$$KID" -o "$$TMP_DIR/exported.pem"; \
	$(BIN) -S "$$STORAGE" account:inspect "$$TMP_DIR/exported.pem"; \
	\
	step "4. Update tags, contacts, and roll over account key"; \
	$(BIN) -S "$$STORAGE" -vv account:update \
		-s "env=pebble" \
		-e "updated@example.com" \
		-t "rotated=true" \
		--remove-tag "suite" \
		--rollover-key -a ecdsa-p384; \
	NEW_THUMBPRINT=$$($(BIN) -S "$$STORAGE" account:inspect -k "$$KID" -f '{{.Thumbprint}}'); \
	test -n "$$NEW_THUMBPRINT" && test "$$THUMBPRINT" != "$$NEW_THUMBPRINT"; \
	\
	step "5. Export rolled-over key, delete local record & re-import ---"; \
	$(BIN) -S "$$STORAGE" -vv account:export -k "$$KID" -o "$$TMP_DIR/exported-new.pem"; \
	$(BIN) -S "$$STORAGE" -vv account:delete -k "$$KID" -f; \
	$(BIN) -S "$$STORAGE" -vv account:import "$$TMP_DIR/exported-new.pem" -t "restored=true"; \
	$(BIN) -S "$$STORAGE" account:inspect; \
	\
	step "6. Deactivate account at Pebble"; \
	$(BIN) -S "$$STORAGE" -vv account:delete -k "$$KID" --deactivate -f; \
	step "All Pebble account tests passed!"

test-certificates: build
	@set -euo pipefail; \
	$(call step_fn); \
	TMP_DIR=$$(mktemp -d); \
	HTTP_BIN="$$TMP_DIR/http01"; \
	PEBBLE_PID=""; \
	HTTP_PID=""; \
	cleanup() { \
		if [ -n "$$HTTP_PID" ]; then kill "$$HTTP_PID" 2>/dev/null || true; fi; \
		if [ -n "$$PEBBLE_PID" ]; then kill "$$PEBBLE_PID" 2>/dev/null || true; fi; \
		wait 2>/dev/null || true; \
		rm -rf "$$TMP_DIR"; \
	}; \
	trap cleanup EXIT; \
	$(call start_pebble); \
	go build -o "$$HTTP_BIN" "$(HTTP01_SRC)"; \
	\
	STORAGE="file://$$TMP_DIR/store"; \
	PEBBLE_DIR="https://127.0.0.1:14000/dir"; \
	TEST_DOMAIN="localhost"; \
	\
	step "1. Register account & render proxy snippets"; \
	$(BIN) -S "$$STORAGE" -vv account:register \
		--agree-tos \
		-d "$$PEBBLE_DIR" \
		-t "env=pebble,suite=e2e"; \
	KID=$$($(BIN) -S "$$STORAGE" account:inspect -t "env=pebble" -f '{{.KID}}'); \
	THUMBPRINT=$$($(BIN) -S "$$STORAGE" account:inspect -t "env=pebble" -f '{{.Thumbprint}}'); \
	test -n "$$KID" && test -n "$$THUMBPRINT"; \
	$(BIN) -S "$$STORAGE" proxy:template caddyfile -t "env=pebble"; \
	\
	step "2. Start stateless HTTP-01 responder on 127.0.0.1:5002"; \
	"$$HTTP_BIN" "$$THUMBPRINT" & \
	HTTP_PID=$$!; \
	sleep 0.5; \
	\
	step "3. Register domain & issue certificate via Pebbl"; \
	$(BIN) -S "$$STORAGE" -vv certificate:register "$$TEST_DOMAIN" \
		-A "env=pebble" \
		-t "env=pebble,service=web" \
		--out-dir "$$TMP_DIR/certs" \
		--reload-cmd "echo 'reloaded after initial register'"; \
	\
	step "4. Inspect, export, renew, re-import, and revoke"; \
	$(BIN) -S "$$STORAGE" certificate:inspect; \
	SERIAL_1=$$($(BIN) -S "$$STORAGE" certificate:inspect "$$TEST_DOMAIN" -f '{{.SerialNumber}}'); \
	test -n "$$SERIAL_1"; \
	$(BIN) -S "$$STORAGE" -vv certificate:export "$$TEST_DOMAIN" -o "$$TMP_DIR/bundle.pem"; \
	$(BIN) -S "$$STORAGE" -vvv certificate:renew "$$TEST_DOMAIN" \
		--force \
		--out-dir "$$TMP_DIR/certs" \
		--reload-cmd "echo 'reloaded after renewal'"; \
	SERIAL_2=$$($(BIN) -S "$$STORAGE" certificate:inspect "$$TEST_DOMAIN" -f '{{.SerialNumber}}'); \
	test -n "$$SERIAL_2" && test "$$SERIAL_1" != "$$SERIAL_2"; \
	$(BIN) -S "$$STORAGE" -vv certificate:delete "$$TEST_DOMAIN" -f; \
	$(BIN) -S "$$STORAGE" -vv certificate:import "$$TMP_DIR/bundle.pem" -t "restored=true"; \
	$(BIN) -S "$$STORAGE" -vv certificate:revoke "$$TEST_DOMAIN" --reason superseded --delete -f; \
	$(BIN) -S "$$STORAGE" -vv account:delete -k "$$KID" --deactivate -f; \
	step "All Pebble certificate & proxy tests passed!"

test-mysql: build-mysql
	@set -euo pipefail; \
	$(call step_fn); \
	TMP_DIR=$$(mktemp -d); \
	HTTP_BIN="$$TMP_DIR/http01"; \
	PEBBLE_PID=""; \
	HTTP_PID=""; \
	CONTAINER_ID=""; \
	cleanup() { \
		if [ -n "$$HTTP_PID" ]; then kill "$$HTTP_PID" 2>/dev/null || true; fi; \
		if [ -n "$$PEBBLE_PID" ]; then kill "$$PEBBLE_PID" 2>/dev/null || true; fi; \
		if [ -n "$$CONTAINER_ID" ]; then $(CONTAINER_RUNTIME) rm -f "$$CONTAINER_ID" >/dev/null 2>&1 || true; fi; \
		wait 2>/dev/null || true; \
		rm -rf "$$TMP_DIR"; \
	}; \
	trap cleanup EXIT; \
	\
	step "1. Verify version build tags & offline schema --dump"; \
	$(BIN_MYSQL) version; \
	$(BIN_MYSQL) version -j | grep -q '"mysql"'; \
	$(BIN_MYSQL) -S "mysql://user:pass@tcp(127.0.0.1:3306)/acme?table=custom_test" storage:mysql:schema --dump --drop; \
	\
	STORAGE="$(MYSQL_DSN)"; \
	if [ -z "$$STORAGE" ]; then \
		if [ -z "$(CONTAINER_RUNTIME)" ]; then \
			echo "Error: neither docker nor podman found, and MYSQL_DSN is empty" >&2; \
			exit 1; \
		fi; \
		step "2. Start ephemeral MariaDB container ($(MYSQL_IMAGE))"; \
		CONTAINER_ID=$$($(CONTAINER_RUNTIME) run -d -P \
			-e MARIADB_ROOT_PASSWORD=rootpass \
			-e MARIADB_DATABASE=acme_test \
			-e MARIADB_USER=acme \
			-e MARIADB_PASSWORD=acmepass \
			"$(MYSQL_IMAGE)"); \
		HOST_PORT=$$($(CONTAINER_RUNTIME) port "$$CONTAINER_ID" 3306/tcp | head -n1 | awk -F: '{print $$NF}'); \
		STORAGE="mysql://acme:acmepass@tcp(127.0.0.1:$$HOST_PORT)/acme_test?table=acme_e2e"; \
		ready=0; \
		for i in $$(seq 1 60); do \
			if $(CONTAINER_RUNTIME) exec "$$CONTAINER_ID" mariadb-admin ping -h 127.0.0.1 -uacme -pacmepass --silent >/dev/null 2>&1 \
				&& $(BIN_MYSQL) -S "$$STORAGE" storage:mysql:schema >/dev/null 2>&1; then \
				ready=1; \
				break; \
			fi; \
			sleep 0.5; \
		done; \
		if [ "$$ready" -ne 1 ]; then \
			echo "MariaDB failed to become ready" >&2; \
			$(CONTAINER_RUNTIME) logs "$$CONTAINER_ID" >&2 || true; \
			exit 1; \
		fi; \
	fi; \
	\
	step "3. Test storage:mysql:schema (--drop -f) & start Pebble"; \
	$(BIN_MYSQL) -S "$$STORAGE" -vv storage:mysql:schema --drop -f; \
	$(call start_pebble); \
	go build -o "$$HTTP_BIN" "$(HTTP01_SRC)"; \
	\
	PEBBLE_DIR="https://127.0.0.1:14000/dir"; \
	TEST_DOMAIN="localhost"; \
	\
	step "4. Register account & certificate in MySQL storage"; \
	$(BIN_MYSQL) -S "$$STORAGE" -vv account:register \
		--agree-tos \
		-d "$$PEBBLE_DIR" \
		-e "admin@example.com" \
		-t "env=mysql,suite=e2e"; \
	KID=$$($(BIN_MYSQL) -S "$$STORAGE" account:inspect -t "env=mysql" -f '{{.KID}}'); \
	THUMBPRINT=$$($(BIN_MYSQL) -S "$$STORAGE" account:inspect -t "env=mysql" -f '{{.Thumbprint}}'); \
	test -n "$$KID" && test -n "$$THUMBPRINT"; \
	\
	"$$HTTP_BIN" "$$THUMBPRINT" & \
	HTTP_PID=$$!; \
	sleep 0.5; \
	\
	$(BIN_MYSQL) -S "$$STORAGE" -vv certificate:register "$$TEST_DOMAIN" \
		-A "env=mysql" \
		-t "env=mysql,service=web" \
		--out-dir "$$TMP_DIR/certs"; \
	\
	step "5. Inspect, renew, revoke, and clean up MySQL records"; \
	$(BIN_MYSQL) -S "$$STORAGE" account:inspect; \
	$(BIN_MYSQL) -S "$$STORAGE" certificate:inspect; \
	$(BIN_MYSQL) -S "$$STORAGE" -vv certificate:renew "$$TEST_DOMAIN" --force; \
	$(BIN_MYSQL) -S "$$STORAGE" -vv certificate:revoke "$$TEST_DOMAIN" --reason superseded --delete -f; \
	$(BIN_MYSQL) -S "$$STORAGE" -vv account:delete -k "$$KID" --deactivate -f; \
	printf '\n\033[1;32m==> All MySQL storage tests passed!\033[0m\n'

test-all: test-accounts test-certificates test-mysql

package-deb:
	@set -euo pipefail; \
	$(call step_fn); \
	TMP_DIR=$$(mktemp -d); \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	mkdir -p dist; \
	GOBIN="$$TMP_DIR" go install "$(NFPM_PKG)"; \
	NFPM_BIN="$$TMP_DIR/nfpm"; \
	\
	build_deb() { \
		local name="$$1"; \
		local tags="$$2"; \
		local desc="$$3"; \
		local bin="$$TMP_DIR/$$name"; \
		local cfg="$$TMP_DIR/nfpm-$$name.yaml"; \
		step "Building $$name ($(PKG_ARCH))"; \
		if [ -n "$$tags" ]; then \
			CGO_ENABLED=0 GOOS=linux GOARCH="$(PKG_ARCH)" go build -trimpath -tags "$$tags" -o "$$bin" .; \
		else \
			CGO_ENABLED=0 GOOS=linux GOARCH="$(PKG_ARCH)" go build -trimpath -o "$$bin" .; \
		fi; \
		sed \
			-e "s|\$${PKG_NAME}|$$name|g" \
			-e "s|\$${VERSION}|$(PKG_VERSION)|g" \
			-e "s|\$${GOARCH}|$(PKG_ARCH)|g" \
			-e "s|\$${BIN_PATH}|$$bin|g" \
			-e "s|\$${VARIANT_DESC}|$$desc|g" \
			packaging/nfpm.yaml > "$$cfg"; \
		"$$NFPM_BIN" package --config "$$cfg" --packager deb --target dist/; \
	}; \
	build_deb "acme-stateless" "" "file:// storage"; \
	build_deb "acme-stateless-mysql" "no_file mysql" "mysql:// storage"; \
	build_deb "acme-stateless-all" "memory mysql" "file://, memory://, and mysql:// storage"; \
	printf '\n\033[1;32m==> Built .deb packages in dist/:\033[0m\n'; \
	ls -lh dist/*.deb