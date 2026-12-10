# Crypt Vault build
#
#   make                 native command-line tool and GUI into dist/
#   make cli             the command-line tool for every platform (pure Go, builds anywhere)
#   make windows         dist/crypt-vault-gui-windows-amd64.exe and the CLI .exe, with icons (needs mingw-w64)
#   make macos-app       on a Mac: dist/Crypt Vault.app   (GOARCH=amd64|arm64 to choose)
#   make test            vet and the test suite            (TESTFLAGS="-short -race" as in CI)
#   make lint            formatting, unhandled errors, deprecated APIs
#   make vuln            known vulnerabilities in dependencies
#   make run             build and start the GUI
#   make clean
#
# VERSION=v1.2.3 stamps the build (shown by "crypt-vault version" and in the
# GUI title bar); by default the current git tag or commit is used.

SHELL       := /bin/sh
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)
GOOS        := $(shell go env GOOS)
HOSTARCH    := $(shell go env GOARCH)
DIST        := dist
TESTFLAGS   ?=

CLI_PKG     := ./cmd/crypt-vault
GUI_PKG     := ./cmd/crypt-vault-gui
# Platforms for "make cli". To build fewer: make cli CLI_PLATFORMS=darwin/arm64
CLI_PLATFORMS := linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64

EXT         := $(if $(filter windows,$(GOOS)),.exe,)
NATIVE_CLI  := $(DIST)/crypt-vault-$(GOOS)-$(HOSTARCH)$(EXT)
NATIVE_GUI  := $(DIST)/crypt-vault-gui-$(GOOS)-$(HOSTARCH)$(EXT)
WINEXE      := $(DIST)/crypt-vault-gui-windows-amd64.exe
# Compiled Windows resources (the .exe icons). The Go linker picks up any
# *_windows_amd64.syso in a main package automatically.
WINRES      := cmd/crypt-vault/rsrc_windows_amd64.syso cmd/crypt-vault-gui/rsrc_windows_amd64.syso
MACAPP      := $(DIST)/Crypt Vault.app
MACARCH     := $(if $(GOARCH),$(GOARCH),$(HOSTARCH))
MINGW_CC    := x86_64-w64-mingw32-gcc
WINDRES     := x86_64-w64-mingw32-windres

.PHONY: all build cli windows macos-app test lint vuln run clean info

all: build

build:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(NATIVE_CLI) $(CLI_PKG)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(NATIVE_GUI) $(GUI_PKG)
	@echo "built $(NATIVE_CLI) $(NATIVE_GUI)"

run: build
	./$(NATIVE_GUI)

# The command-line tool needs no C compiler, so every platform builds from here.
# The Windows amd64 .exe gets its icon from a compiled resource (see "windows").
CLI_RES     := $(if $(filter windows/amd64,$(CLI_PLATFORMS)),cmd/crypt-vault/rsrc_windows_amd64.syso)
cli: $(CLI_RES)
	@mkdir -p $(DIST)
	@for p in $(CLI_PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "crypt-vault $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(DIST)/crypt-vault-$$os-$$arch$$ext $(CLI_PKG) || exit 1; \
	done

test:
	go vet ./...
	go test $(TESTFLAGS) ./...

# Static checks: formatting, unhandled errors, deprecated APIs, common bugs.
# errcheck runs without its usual exemptions (writes to in-memory buffers
# and the like), which is how strictly GoLand's inspection reports them.
# The tools are run at pinned versions and need no installation.
ERRCHECK    := github.com/kisielk/errcheck@v1.30.0
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt on the files above"; exit 1; }
	go vet ./...
	go run $(ERRCHECK) -excludeonly -exclude /dev/null ./...
	go run $(STATICCHECK) -checks "all,-ST1000,-ST1003,-ST1020,-ST1021,-ST1022" ./...

# Known vulnerabilities in the dependencies that this code actually reaches.
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

%/rsrc_windows_amd64.syso: assets/icon/app.rc assets/icon/crypt-vault.ico
	@if command -v "$(WINDRES)" >/dev/null 2>&1; then \
		cd assets/icon && "$(WINDRES)" -O coff -o ../../$@ app.rc; \
	else \
		echo "warning: $(WINDRES) not found; the .exe will have no icon"; \
	fi

windows: $(WINRES)
	@mkdir -p $(DIST)
	@command -v "$(MINGW_CC)" >/dev/null 2>&1 || { \
		echo "No Windows cross-compiler. Install it:  sudo apt install gcc-mingw-w64-x86-64"; exit 1; }
	CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC="$(MINGW_CC)" \
		go build -trimpath -ldflags "-H windowsgui $(LDFLAGS) -extldflags=-static" -o $(WINEXE) $(GUI_PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST)/crypt-vault-windows-amd64.exe $(CLI_PKG)
	@echo "built $(WINEXE) $(DIST)/crypt-vault-windows-amd64.exe"

macos-app:
	@rm -rf "$(MACAPP)"
	@mkdir -p "$(MACAPP)/Contents/MacOS" "$(MACAPP)/Contents/Resources"
	CGO_ENABLED=1 GOOS=darwin GOARCH=$(MACARCH) go build -trimpath -ldflags "$(LDFLAGS)" -o "$(MACAPP)/Contents/MacOS/crypt-vault-gui" $(GUI_PKG)
	cp assets/icon/crypt-vault.icns "$(MACAPP)/Contents/Resources/icon.icns"
	sed 's/@VERSION@/$(patsubst v%,%,$(VERSION))/g' assets/macos/Info.plist > "$(MACAPP)/Contents/Info.plist"
	@echo "built $(MACAPP) ($(MACARCH))"

clean:
	rm -rf $(DIST) $(WINRES)

# Shows which toolchain a build would use.
info:
	@echo "version:          $(VERSION)"
	@echo "windows compiler: $$(command -v $(MINGW_CC) || echo 'not found (needed for make windows)')"
	@echo "windows windres:  $$(command -v $(WINDRES) || echo 'not found (the .exe files get no icon)')"
