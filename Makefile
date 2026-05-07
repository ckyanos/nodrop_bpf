SHELL := /bin/bash

BUILD_DIR ?= build
CMAKE ?= cmake

.PHONY: bpf bpf_load bpf_verify bpf_bench bpf_unified_bench nodrop_kmod_cli nodrop_kmod_cli_install nodrop_kmod_cli_uninstall nodrop_bpf_ctl nodrop_bpf_ctl_install nodrop_bpf_ctl_uninstall nodrop_bpf_install nodrop_bpf_uninstall load_bpf configure clean help

help:
	@echo "Targets:"
	@echo "  make bpf       - configure (if needed) and build eBPF binaries"
	@echo "  make bpf_load  - run nodrop in short --live self mode"
	@echo "  make bpf_verify - build + live smoke + log generation check"
	@echo "  make bpf_bench - run super-producer benchmark matrix"
	@echo "  make bpf_unified_bench - run unified 4-collector x 3-workload benchmark"
	@echo "  make nodrop_kmod_cli - build ioctl CLI (nodrop_kmod_ctl)"
	@echo "  make nodrop_kmod_cli_install - install /usr/bin/nodrop_kmod_ctl"
	@echo "  make nodrop_kmod_cli_uninstall - remove /usr/bin/nodrop_kmod_ctl"
	@echo "  make nodrop_bpf_ctl - build nodrop_bpf ctl (nodrop_bpf_ctl)"
	@echo "  make nodrop_bpf_ctl_install - install /usr/bin/nodrop_bpf_ctl"
	@echo "  make nodrop_bpf_ctl_uninstall - remove /usr/bin/nodrop_bpf_ctl"
	@echo "  make nodrop_bpf_install - install /usr/bin/nodrop_bpf control entry"
	@echo "  make nodrop_bpf_uninstall - remove /usr/bin/nodrop_bpf runtime files"
	@echo "  make clean     - remove build directory"

configure:
	@$(CMAKE) -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release

bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target bpf -j2

bpf_load: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

bpf_verify:
	@BUILD_DIR=$(BUILD_DIR) ./scripts/tests/bpf_runtime_smoke.sh

bpf_bench:
	@BUILD_DIR=$(BUILD_DIR) ./scripts/tests/bpf_drop_policy_bench.sh

bpf_unified_bench:
	@python3 ./scripts/tests/unified_capture_bench.py --build-dir $(BUILD_DIR)

nodrop_kmod_cli: configure
	@$(CMAKE) --build $(BUILD_DIR) --target nodrop_kmod_ctl -j2

nodrop_kmod_cli_install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_kmod_cli -j2

nodrop_kmod_cli_uninstall:
	@rm -f /usr/bin/nodrop_kmod_ctl

nodrop_bpf_ctl: configure
	@$(CMAKE) --build $(BUILD_DIR) --target nodrop_bpf_ctl -j2

nodrop_bpf_ctl_install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_bpf_ctl -j2

nodrop_bpf_ctl_uninstall:
	@rm -f /usr/bin/nodrop_bpf_ctl

nodrop_bpf_install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_bpf -j2

nodrop_bpf_uninstall:
	@rm -f /usr/bin/nodrop_bpf /usr/bin/nodrop_bpf_ctl /usr/bin/nodrop_bpf_collector
	@rm -rf /usr/lib/nodrop_bpf

load_bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

clean:
	@rm -rf $(BUILD_DIR)
