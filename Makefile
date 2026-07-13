SHELL := /bin/bash

BUILD_DIR ?= build
BUILD_TYPE ?= Release
CMAKE ?= cmake
TARGET_UID ?= 1000
DURATION_SEC ?= 0
DEMO_DURATION_SEC ?= 12
ALLOW_MODULE_RELOAD ?= 0
BOOTSTRAP_MUSL ?= 1
BENCH_OUT ?= $(CURDIR)/bench/unified_capture_$$(date +%Y%m%d_%H%M%S)
VM ?= kmod-noble-68
VM_SNAPSHOT ?= clean
GUEST_USER ?= kmoddebug
LAB_ROOT ?= /srv/kernel-module-lab
SSH_KEY ?= /root/.ssh/kernel_module_lab
VM_TIMEOUT ?= 900
KEEP_VM_ON_FAILURE ?= 0
FALCO_VERSION ?= 0.44.1
FORCE ?= 0
HISTORY_ALLOW_MISSING_LAB ?= 0

export TITLE TYPE RISK RECORD FORCE LAB_ROOT

NODROP_KERNEL_RELEASE ?=
NODROP_KDIR ?=
NODROP_KBUILD_BTF ?=
MONITOR_PATH ?=

CMAKE_CONFIG_ARGS := -DCMAKE_BUILD_TYPE=$(BUILD_TYPE)
ifneq ($(strip $(NODROP_KERNEL_RELEASE)),)
CMAKE_CONFIG_ARGS += -DNODROP_KERNEL_RELEASE=$(NODROP_KERNEL_RELEASE)
endif
ifneq ($(strip $(NODROP_KDIR)),)
CMAKE_CONFIG_ARGS += -DNODROP_KDIR=$(NODROP_KDIR)
endif
ifneq ($(strip $(NODROP_KBUILD_BTF)),)
CMAKE_CONFIG_ARGS += -DNODROP_KBUILD_BTF=$(NODROP_KBUILD_BTF)
endif
ifneq ($(strip $(MONITOR_PATH)),)
CMAKE_CONFIG_ARGS += -DMONITOR_PATH=$(MONITOR_PATH)
endif

.PHONY: help bootstrap configure build falco-plugin vm-build check agent-check dev-start dev-resume dev-check \
	dev-finalize workflow-heartbeat hooks-install hooks-test history-audit smoke lua-smoke falco-smoke demo-up demo-down \
	demo-check demo-runtime bench-smoke bench guest-build guest-smoke \
	guest-lua-smoke guest-falco-smoke guest-demo-runtime guest-bench-smoke guest-bench install uninstall clean \
	bpf bpf_load bpf_verify bpf_unified_bench nodrop_kmod_cli \
	nodrop_kmod_cli_install nodrop_kmod_cli_uninstall nodrop_bpf_ctl \
	nodrop_bpf_ctl_install nodrop_bpf_ctl_uninstall nodrop_bpf_install \
	nodrop_bpf_uninstall load_bpf

help:
	@printf '%s\n' \
		'NoDrop BPF workflow targets:' \
		'  make bootstrap       - initialize submodules and prepare build dependencies' \
		'  make configure       - configure CMake in BUILD_DIR (default: build)' \
		'  make build           - build loader, control tool, kernel module, and monitor' \
		'  make falco-plugin    - build the optional Falco source plugin' \
		'  make vm-build        - build in the disposable VM (default: kmod-noble-68)' \
		'  make check           - run deterministic non-root validation' \
		'  make agent-check     - run fast checks intended for Agent completion gates' \
		'  make dev-start       - create and activate a mandatory development record' \
		'  make dev-resume      - resume an in-progress development record' \
		'  make dev-check       - validate the active development record' \
		'  make dev-finalize    - validate and accept a completed development record' \
		'  make workflow-heartbeat - audit repeated corrections and promotion actions' \
		'  make hooks-install   - select the tracked repository Git Hooks' \
		'  make hooks-test      - test records and Hooks in temporary Git repositories' \
		'  make history-audit   - validate historical commit, VM, and document mappings' \
		'  make smoke           - run strict smoke inside the disposable VM' \
		'  make lua-smoke       - validate Lua policy execution inside the disposable VM' \
		'  make falco-smoke     - install Falco and validate the plugin end to end in the VM' \
		'  make demo-up         - start Prometheus/Grafana observability services' \
		'  make demo-down       - stop observability services' \
		'  make demo-check      - validate exporter, Prometheus, and Grafana configuration' \
		'  make demo-runtime    - run observability runtime acceptance in the VM' \
		'  make bench-smoke     - run a short NoDrop-only benchmark in the VM' \
		'  make bench           - run the full benchmark in the selected VM' \
		'  sudo -E make install - install NoDrop BPF runtime files' \
		'  sudo -E make uninstall - remove installed runtime files' \
		'' \
		'Overrides: BUILD_DIR, BUILD_TYPE, TARGET_UID, DURATION_SEC,' \
		'ALLOW_MODULE_RELOAD, NODROP_KERNEL_RELEASE, NODROP_KDIR,' \
		'NODROP_KBUILD_BTF, MONITOR_PATH, BENCH_OUT, VM, GUEST_USER,' \
		'LAB_ROOT, SSH_KEY, VM_TIMEOUT, KEEP_VM_ON_FAILURE, VM_SNAPSHOT, DEMO_DURATION_SEC, FALCO_VERSION.'

bootstrap: hooks-install
	@BOOTSTRAP_MUSL=$(BOOTSTRAP_MUSL) ./scripts/dev/bootstrap.sh

configure:
	@$(CMAKE) -S . -B $(BUILD_DIR) $(CMAKE_CONFIG_ARGS)

build: configure
	@$(CMAKE) --build $(BUILD_DIR) --target bpf -j"$$(nproc)"

falco-plugin:
	@$(MAKE) -C falco_plugin build

vm-build:
	@$(call run_vm,build)

check:
	@BUILD_DIR=$(BUILD_DIR) ./scripts/dev/check.sh

agent-check:
	@BUILD_DIR=$(BUILD_DIR) ./scripts/dev/agent-check.sh

dev-start:
	@test -n "$${TITLE}" || { echo 'TITLE is required' >&2; exit 2; }
	@test -n "$${TYPE}" || { echo 'TYPE is required' >&2; exit 2; }
	@test -n "$${RISK}" || { echo 'RISK is required' >&2; exit 2; }
	@python3 scripts/dev/development_record.py start --title "$${TITLE}" --type "$${TYPE}" --risk "$${RISK}"

dev-resume:
	@test -n "$${RECORD}" || { echo 'RECORD is required' >&2; exit 2; }
	@python3 scripts/dev/development_record.py resume --record "$${RECORD}"

dev-check:
	@if [[ -n "$${RECORD}" ]]; then \
		python3 scripts/dev/development_record.py check --record "$${RECORD}"; \
	else \
		python3 scripts/dev/development_record.py check; \
	fi

dev-finalize:
	@test -n "$${RECORD}" || { echo 'RECORD is required' >&2; exit 2; }
	@python3 scripts/dev/development_record.py finalize --record "$${RECORD}"

workflow-heartbeat:
	@python3 scripts/dev/development_record.py heartbeat

hooks-install:
	@./scripts/dev/install-hooks.sh

hooks-test:
	@python3 -m unittest discover -s scripts/tests -p 'test_development_workflow.py'

history-audit:
	@python3 scripts/dev/development_record.py history-audit --lab-root "$${LAB_ROOT}" \
		$(if $(filter 1,$(HISTORY_ALLOW_MISSING_LAB)),--allow-missing-lab)

define run_vm
VM=$(VM) VM_SNAPSHOT=$(VM_SNAPSHOT) GUEST_USER=$(GUEST_USER) LAB_ROOT=$(LAB_ROOT) SSH_KEY=$(SSH_KEY) \
VM_TIMEOUT=$(VM_TIMEOUT) KEEP_VM_ON_FAILURE=$(KEEP_VM_ON_FAILURE) \
BUILD_TYPE=$(BUILD_TYPE) TARGET_UID=$(TARGET_UID) DURATION_SEC=$(DURATION_SEC) \
DEMO_DURATION_SEC=$(DEMO_DURATION_SEC) \
FALCO_VERSION=$(FALCO_VERSION) \
ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) BENCH_OUT=$(BENCH_OUT) \
	./scripts/lab/run-vm.sh $(1)
endef

smoke:
	@$(call run_vm,smoke)

lua-smoke:
	@$(call run_vm,lua-smoke)

falco-smoke:
	@$(call run_vm,falco-smoke)

demo-up:
	@docker compose -f observability/docker-compose.yml up -d

demo-down:
	@docker compose -f observability/docker-compose.yml down

demo-check:
	@./scripts/dev/demo-check.sh

demo-runtime:
	@$(call run_vm,demo-runtime)

bench-smoke:
	@$(call run_vm,bench-smoke)

bench:
	@$(call run_vm,bench)

# Internal Guest-only targets. The guard makes direct execution on the host fail.
guest-build:
	@./scripts/lab/guest-guard.sh
	@$(MAKE) build BUILD_DIR=$(BUILD_DIR) BUILD_TYPE=$(BUILD_TYPE)

guest-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DURATION_SEC=$(DURATION_SEC) NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/smoke.sh

guest-lua-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DURATION_SEC=$(DURATION_SEC) NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/lua-smoke.sh

guest-falco-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DURATION_SEC=$(DURATION_SEC) NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		FALCO_VERSION=$(FALCO_VERSION) ./scripts/dev/falco-smoke.sh

guest-demo-runtime: guest-build
	@./scripts/lab/guest-guard.sh
	@./scripts/lab/provision-observability-guest.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DURATION_SEC=$(DURATION_SEC) NODROP_BPF_MAINTENANCE_WINDOW=$(ALLOW_MODULE_RELOAD) \
		./observability/run_runtime_acceptance.sh

guest-bench-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) ./scripts/dev/bench-smoke.sh

guest-bench: guest-build
	@./scripts/lab/guest-guard.sh
	@python3 ./scripts/tests/unified_capture_bench.py \
		--build-dir $(abspath $(BUILD_DIR)) --out-dir "$(BENCH_OUT)" --strict-invariants

install: configure
	@$(CMAKE) --build $(BUILD_DIR) --target install_nodrop_bpf -j"$$(nproc)"

uninstall:
	@rm -f /usr/bin/nodrop_bpf /usr/bin/nodrop_bpf_ctl /usr/bin/nodrop_bpf_collector
	@rm -rf /usr/lib/nodrop_bpf

clean:
	@rm -rf -- "$(BUILD_DIR)"

# Compatibility targets retained for existing scripts and documentation.
bpf: build

bpf_load: smoke

bpf_verify: smoke

bpf_unified_bench: bench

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

nodrop_bpf_install: install

nodrop_bpf_uninstall: uninstall

load_bpf: smoke
