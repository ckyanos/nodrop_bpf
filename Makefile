SHELL := /bin/bash

BUILD_DIR ?= build
CMAKE ?= cmake

.PHONY: bpf bpf_load load_bpf configure clean help

help:
	@echo "Targets:"
	@echo "  make bpf       - configure (if needed) and build eBPF binaries"
	@echo "  make bpf_load  - run nodrop in short --live self mode"
	@echo "  make clean     - remove build directory"

configure:
	@$(CMAKE) -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release

bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target bpf -j2

bpf_load: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

load_bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

clean:
	@rm -rf $(BUILD_DIR)
