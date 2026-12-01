# SPDX-License-Identifier: Apache-2.0
# Copyright 2022 Authors of KubeArmor
CURDIR     := $(shell pwd)
INSTALLDIR := $(shell go env GOPATH)/bin/
GOOS   ?= $(shell go env GOOS)
GOARCH ?= $(shell go env GOARCH)
# GOEXPERIMENT=jsonv2 is set per command below. Exporting it for every command
# breaks the toolchain switch to the Go version named in go.mod.

# Required so Go bypasses the public module proxy for private accuknox packages.
export GOPRIVATE = github.com/accuknox/*

# On local dev machines (CI sets CI=true automatically), rewrite HTTPS GitHub
# URLs to SSH so private repos are fetched using SSH keys instead of prompting
# for a username/password. CI workflows configure HTTPS token auth separately
# via a global git config step, so we skip this there.
ifndef CI
export GIT_CONFIG_COUNT = 1
export GIT_CONFIG_KEY_0 = url.git@github.com:.insteadOf
export GIT_CONFIG_VALUE_0 = https://github.com/
endif

# Compile RRA submodule beforehand for embedding in Knoxctl
RRADIR      := $(CURDIR)/pkg/vm
# Compile cbomkit-theia submodule beforehand for embedding in Knoxctl
CBOMDIR     := $(CURDIR)/pkg/cbom
# Compile trivy submodule beforehand for embedding in Knoxctl (as imgscan)
IMGSCANDIR  := $(CURDIR)/pkg/imagescan
BINSDIR     := $(CURDIR)/pkg/tools/bins

# Resolve the imgscan binary name (imgscan.exe on Windows, imgscan elsewhere)
ifeq ($(GOOS),windows)
IMGSCAN_BIN := imgscan.exe
else
IMGSCAN_BIN := imgscan
endif

.DEFAULT_GOAL := build

# Version information for the binary. Replaces govvv, which is not needed here.
GIT_SUMMARY := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_DATE  := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION_PKG := github.com/accuknox/accuknox-cli-v2/pkg/version
GIT_INFO    := -X $(VERSION_PKG).GitSummary=$(GIT_SUMMARY) -X $(VERSION_PKG).BuildDate=$(BUILD_DATE)

# Stage the downloaded tools first: this step clears the bins directory of
# earlier downloads, so the built-in imgscan binary is written after it.
prebuild:
	git submodule update --init --recursive
	cd $(RRADIR)/RRA; go mod tidy; CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -ldflags "-w -s ${GIT_INFO}" -o $(RRADIR)/rra-agent
	cd $(CBOMDIR)/cbomkit-theia; go mod tidy; CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -ldflags "-w -s" -o $(CBOMDIR)/cbomkit-theia-bin
	go run ./scripts/stagetools -os $(GOOS) -arch $(GOARCH) -bins $(BINSDIR)
	cd $(IMGSCANDIR)/trivy; go mod tidy; GOEXPERIMENT=jsonv2 CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -ldflags "-w -s" -o $(BINSDIR)/$(IMGSCAN_BIN) ./cmd/trivy/
	touch $(BINSDIR)/placeholder

.PHONY: build
build: prebuild

	cd $(CURDIR); go mod tidy; GOEXPERIMENT=jsonv2 CGO_ENABLED=0 go build -ldflags "-w -s ${GIT_INFO}" -o knoxctl

.PHONY: debug
debug: prebuild
	cd $(CURDIR); go mod tidy; GOEXPERIMENT=jsonv2 CGO_ENABLED=0 go build -ldflags "${GIT_INFO}" -o knoxctl

.PHONY: install
install: prebuild build
	install -m 0755 knoxctl $(DESTDIR)$(INSTALLDIR)

.PHONY: clean
clean:
	cd $(CURDIR); rm -fr knoxctl dist


.PHONY: protobuf
vm-protobuf:
	cd $(CURDIR)/vm/protobuf; protoc --proto_path=. --go_opt=paths=source_relative --go_out=plugins=grpc:. vm.proto

.PHONY: gofmt
gofmt: prebuild
	cd $(CURDIR); gofmt -s -d $(shell find . -type f -name '*.go' -print)
	cd $(CURDIR); test -z "$(shell gofmt -s -l $(shell find . -type f -name '*.go' -print) | tee /dev/stderr)"

.PHONY: golint
golint: prebuild
ifeq (, $(shell which golint))
	@{ \
	set -e ;\
	GOLINT_TMP_DIR=$$(mktemp -d) ;\
	cd $$GOLINT_TMP_DIR ;\
	go mod init tmp ;\
	go get -u golang.org/x/lint/golint ;\
	rm -rf $$GOLINT_TMP_DIR ;\
	}
endif
	cd $(CURDIR); golint ./...

.PHONY: gosec
gosec:prebuild
ifeq (, $(shell which gosec))
	@{ \
	set -e ;\
	GOSEC_TMP_DIR=$$(mktemp -d) ;\
	cd $$GOSEC_TMP_DIR ;\
	go mod init tmp ;\
	go get github.com/securego/gosec/v2/cmd/gosec ;\
	go install github.com/securego/gosec/v2/cmd/gosec ;\
	rm -rf $$GOSEC_TMP_DIR ;\
	}
endif
	cd $(CURDIR);gosec -exclude-dir=pkg/vm/RRA -exclude-dir=pkg/cbom/cbomkit-theia -exclude-dir=pkg/imagescan/trivy ./...

.PHONY: test 
test: prebuild
	./scripts/tests.sh

.PHONY: local-release
local-release: prebuild build
ifeq (, $(shell which goreleaser))
	@{ \
	set -e ;\
	go install github.com/goreleaser/goreleaser@latest ;\
	}
endif
	cd $(CURDIR); VERSION=$(shell git describe --tags --always --dirty) goreleaser release --clean --skip=publish --skip=sign --skip=validate --snapshot --parallelism 1
