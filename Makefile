.PHONY: build build-web build-go test clean install uninstall

BINARY := wireremora
INSTALL_DIR ?= $(HOME)/.local/bin

build: build-web build-go

build-web:
	cd web && npm install && npm run build
	touch internal/webui/dist/.gitkeep

build-go:
	go build -o $(BINARY) ./cmd/wireremora

test:
	go test -v -race ./...

clean:
	rm -f $(BINARY)
	rm -rf internal/webui/dist/*
	touch internal/webui/dist/.gitkeep

install: build
	mkdir -p "$(INSTALL_DIR)"
	install -m 755 "$(BINARY)" "$(INSTALL_DIR)/$(BINARY)"
	@echo "Installed $(BINARY) to $(INSTALL_DIR)/$(BINARY)"

uninstall:
	rm -f "$(INSTALL_DIR)/$(BINARY)"
	@echo "Removed $(INSTALL_DIR)/$(BINARY)"
