SHELL := /bin/bash

BUILD_DIR ?= build
CMAKE ?= cmake

.PHONY: bpf bpf_load bpf_verify bpf_bench bpf_unified_bench bpf_coop_verify bpf_threadiso_poc bpf_threadiso_poc_run nodrop_kmod_cli nodrop_kmod_cli_install nodrop_kmod_cli_uninstall nodrop_hybrid_ctl nodrop_hybrid_ctl_install nodrop_hybrid_ctl_uninstall load_bpf configure clean help

help:
	@echo "Targets:"
	@echo "  make bpf       - configure (if needed) and build eBPF binaries"
	@echo "  make bpf_load  - run nodrop in short --live self mode"
	@echo "  make bpf_verify - build + live smoke + log generation check"
	@echo "  make bpf_bench - run super-producer benchmark matrix"
	@echo "  make bpf_unified_bench - run unified 4-collector x 3-workload benchmark"
	@echo "  make bpf_coop_verify - run cooperative self-consume smoke"
	@echo "  make bpf_threadiso_poc - build strict-thread-isolation capability PoC"
	@echo "  make bpf_threadiso_poc_run - run strict-thread-isolation capability PoC"
	@echo "  make nodrop_kmod_cli - build ioctl CLI (nodrop_kmod_ctl)"
	@echo "  make nodrop_kmod_cli_install - install /usr/bin/nodrop_kmod_ctl"
	@echo "  make nodrop_kmod_cli_uninstall - remove /usr/bin/nodrop_kmod_ctl"
	@echo "  make nodrop_hybrid_ctl - build hybrid ctl (nodrop_hybrid_ctl)"
	@echo "  make nodrop_hybrid_ctl_install - install /usr/bin/nodrop_hybrid_ctl"
	@echo "  make nodrop_hybrid_ctl_uninstall - remove /usr/bin/nodrop_hybrid_ctl"
	@echo "  make clean     - remove build directory"

configure:
	@$(CMAKE) -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release

bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target bpf -j2

bpf_load: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

bpf_verify:
	@BUILD_DIR=$(BUILD_DIR) /root/bpf2/nodrop_bpf/scripts/tests/bpf_runtime_smoke.sh

bpf_bench:
	@BUILD_DIR=$(BUILD_DIR) /root/bpf2/nodrop_bpf/scripts/tests/bpf_drop_policy_bench.sh

bpf_unified_bench:
	@python3 /root/bpf2/nodrop_bpf/scripts/tests/unified_capture_bench.py --build-dir $(BUILD_DIR)

bpf_coop_verify:
	@BUILD_DIR=$(BUILD_DIR) /root/bpf2/nodrop_bpf/scripts/tests/bpf_coop_self_consume_smoke.sh

bpf_threadiso_poc: configure
	@$(CMAKE) --build $(BUILD_DIR) --target threadiso_poc -j2

bpf_threadiso_poc_run: bpf_threadiso_poc
	@timeout 10s $(BUILD_DIR)/bpf_framework/threadiso_poc --duration-sec 3

nodrop_kmod_cli: configure
	@$(CMAKE) --build $(BUILD_DIR) --target nodrop_kmod_ctl -j2

nodrop_kmod_cli_install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_kmod_cli -j2

nodrop_kmod_cli_uninstall:
	@rm -f /usr/bin/nodrop_kmod_ctl

nodrop_hybrid_ctl: configure
	@$(CMAKE) --build $(BUILD_DIR) --target nodrop_hybrid_ctl -j2

nodrop_hybrid_ctl_install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_hybrid_ctl -j2

nodrop_hybrid_ctl_uninstall:
	@rm -f /usr/bin/nodrop_hybrid_ctl

load_bpf: configure
	@$(CMAKE) --build $(BUILD_DIR) --target load_bpf

clean:
	@rm -rf $(BUILD_DIR)
