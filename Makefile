SHELL := /bin/bash

BUILD_DIR ?= build
BUILD_TYPE ?= Release
CMAKE ?= cmake
TARGET_UID ?= 1000
DURATION_SEC ?= 0
MONITOR_MT_ROUNDS ?= 8
MONITOR_MT_WRITES ?= 128
MONITOR_MT_TIMEOUT_SEC ?= 45
MONITOR_MT_READY_TIMEOUT_SEC ?= 15
WATERMARK_TIMEOUT_SEC ?= 90
WATERMARK_READY_TIMEOUT_SEC ?= 20
RAW_OUTPUT_FAILURE_TIMEOUT_SEC ?= 90
RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC ?= 20
ARMED_STOP_PROBE_CALLS ?= 256
ARMED_STOP_TIMEOUT_SEC ?= 12
ARMED_STOP_READY_TIMEOUT_SEC ?= 15
DEMO_DURATION_SEC ?= 12
DEMO_HOLD_SEC ?= 300
ALLOW_MODULE_RELOAD ?= 0
BOOTSTRAP_MUSL ?= 1
BENCH_OUT ?= $(CURDIR)/bench/unified_capture_$$(date +%Y%m%d_%H%M%S)
BENCH_REPEATS ?= 10
BENCH_SEED ?= 20260713
BENCH_VM_TIMEOUT ?= 7200
BENCH_ACCEPTED_BASELINE ?=
BENCH_WRITE_ACCEPTED_BASELINE ?=
BENCH_GOVERNOR ?= performance
SYSDIG_VERSION ?= 0.41.4
SYSDIG_COMMIT ?= 7f09646f010f257f3854bc7a6cfbf432c85897d3
SYSDIG_BENCH_ARTIFACT_DIR ?= $(LAB_ROOT)/artifacts/nodrop_bpf/sysdig/$(SYSDIG_VERSION)-$(SYSDIG_COMMIT)/provision-v2/$(VM)
SYSDIG_BENCH_MIN_FREE_GB ?= 14
SYSDIG_BENCH_VM_TIMEOUT ?= 14400
SYSDIG_BENCH_SMOKE_MODES ?=
SYSDIG_BENCH_SMOKE_WORKLOADS ?=
CONTROLLED_TARGETED ?= 0
CONTROLLED_TARGETED_SMOKE ?= 0
CONTROLLED_TARGETED_PROFILE ?= burst
CONTROLLED_TARGETED_MODES ?= baseline,nodrop-targeted,sysdig-kmod-filtered,sysdig-modern-bpf-filtered
CONTROLLED_TARGETED_WORKLOADS ?= common_event_oracle
SYSDIG_BENCH_RESULT_BUDGET_BYTES ?= 9663676416
SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES ?= 15032385536
SYSDIG_BENCH_RESERVE_BYTES ?= 5368709120
REMOTE_SHORT_TIMEOUT_SEC ?= 60
REMOTE_LONG_TIMEOUT_SEC ?= 1800
REMOTE_TRANSFER_TIMEOUT_SEC ?= 7200
RSYNC_IO_TIMEOUT_SEC ?= 120
RAW_HOUSEKEEPING_TIMEOUT_SEC ?= 3600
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

export TITLE TYPE RISK RECORD FORCE LAB_ROOT SYSDIG_BENCH_SMOKE_MODES SYSDIG_BENCH_SMOKE_WORKLOADS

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
	demo-check demo-runtime monitor-mt-smoke watermark-smoke raw-output-failure-smoke armed-stop-smoke xstate-smoke bench-smoke bench sysdig-bench-provision sysdig-bench-smoke sysdig-bench sysdig-bench-formal guest-build guest-smoke \
	sysdig-targeted-bench-smoke sysdig-targeted-bench \
	sysdig-targeted-normal-bench-smoke sysdig-targeted-normal-bench \
	sysdig-targeted-normal-5k-bench-smoke sysdig-targeted-normal-5k-bench \
	results-publish results-check \
	demo-showcase lua-bench-smoke lua-bench lua-bench-noise-smoke guest-lua-smoke guest-falco-smoke guest-demo-runtime \
	guest-demo-showcase guest-monitor-mt-smoke guest-watermark-smoke guest-raw-output-failure-smoke guest-armed-stop-smoke guest-xstate-smoke guest-bench-smoke guest-bench guest-sysdig-bench-provision guest-sysdig-bench-smoke guest-sysdig-bench-formal guest-lua-bench-smoke guest-lua-bench guest-lua-bench-noise-smoke install uninstall clean \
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
		'  make demo-showcase   - run the interactive analysis showcase in a disposable VM' \
		'  make monitor-mt-smoke - stress concurrent first monitor entry in one process in the VM' \
		'  make watermark-smoke - verify repeated per-thread watermark flushes remain lossless' \
		'  make raw-output-failure-smoke - verify raw output failure is visible and teardown-safe' \
		'  make armed-stop-smoke - verify an armed syscall drains across control stop in the VM' \
		'  make xstate-smoke    - preserve original stack and x87/MXCSR/XMM/YMM across VM handoffs' \
		'  make sysdig-bench-provision - build and cache pinned Sysdig comparison artifacts' \
		'  make sysdig-bench-smoke - run the short NoDrop/Sysdig comparison in nodrop-compare-68' \
		'  make sysdig-bench     - run the formal offline NoDrop/Sysdig comparison' \
		'  make sysdig-targeted-bench-smoke - run the controlled workload-filtered comparison smoke' \
		'  make sysdig-targeted-bench - run the controlled workload-filtered comparison' \
		'  make sysdig-targeted-normal-bench-smoke - run the paced normal-load comparison smoke' \
		'  make sysdig-targeted-normal-bench - run the paced normal-load comparison' \
		'  make sysdig-targeted-normal-5k-bench-smoke - run the paced 5k normal-load comparison smoke' \
		'  make sysdig-targeted-normal-5k-bench - run the paced 5k normal-load comparison' \
		'  make bench-smoke     - compatibility alias for sysdig-bench-smoke' \
		'  make bench           - compatibility alias for sysdig-bench' \
		'  make results-publish - publish two clean accepted benchmark series' \
		'  make results-check   - verify the committed public result package and README blocks' \
		'  make lua-bench-smoke - run the four-mode Lua overhead functional smoke' \
		'  make lua-bench       - run the formal Lua overhead/isolation suite' \
		'  sudo -E make install - install NoDrop BPF runtime files' \
		'  sudo -E make uninstall - remove installed runtime files' \
		'' \
		'Overrides: BUILD_DIR, BUILD_TYPE, TARGET_UID, DURATION_SEC, MONITOR_MT_ROUNDS,' \
		'MONITOR_MT_WRITES, MONITOR_MT_TIMEOUT_SEC, MONITOR_MT_READY_TIMEOUT_SEC,' \
		'WATERMARK_TIMEOUT_SEC, WATERMARK_READY_TIMEOUT_SEC,' \
		'RAW_OUTPUT_FAILURE_TIMEOUT_SEC, RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC,' \
		'ARMED_STOP_PROBE_CALLS, ARMED_STOP_TIMEOUT_SEC, ARMED_STOP_READY_TIMEOUT_SEC,' \
		'ALLOW_MODULE_RELOAD, NODROP_KERNEL_RELEASE, NODROP_KDIR,' \
		'NODROP_KBUILD_BTF, MONITOR_PATH, BENCH_OUT, VM, GUEST_USER,' \
		'LAB_ROOT, SSH_KEY, VM_TIMEOUT, KEEP_VM_ON_FAILURE, VM_SNAPSHOT, DEMO_DURATION_SEC,' \
		'DEMO_HOLD_SEC, BENCH_REPEATS, BENCH_SEED, BENCH_VM_TIMEOUT,' \
		'BENCH_ACCEPTED_BASELINE, BENCH_WRITE_ACCEPTED_BASELINE, BENCH_GOVERNOR, FALCO_VERSION,' \
		'SYSDIG_BENCH_ARTIFACT_DIR, SYSDIG_BENCH_MIN_FREE_GB, SYSDIG_BENCH_VM_TIMEOUT,' \
		'SYSDIG_BENCH_SMOKE_MODES, SYSDIG_BENCH_SMOKE_WORKLOADS,' \
		'CONTROLLED_TARGETED, CONTROLLED_TARGETED_SMOKE, CONTROLLED_TARGETED_PROFILE,' \
		'CONTROLLED_TARGETED_MODES,' \
		'CONTROLLED_TARGETED_WORKLOADS,' \
		'INTERNAL_SERIES, SYSDIG_SERIES.'

bootstrap: hooks-install
	@BOOTSTRAP_MUSL=$(BOOTSTRAP_MUSL) ./scripts/dev/bootstrap.sh

configure:
	@$(CMAKE) -S . -B $(BUILD_DIR) $(CMAKE_CONFIG_ARGS)

build: configure
	@$(CMAKE) --build $(BUILD_DIR) --target bpf -j"$$(nproc)"
	@BUILD_DIR="$(abspath $(BUILD_DIR))" NODROP_REQUIRE_BUILT_STARTUP_OBJECT=1 \
		python3 -m unittest -q \
		scripts.tests.test_monitor_startup_binding.MonitorStartupBindingTests.test_built_pre_relocation_validator_has_no_got_or_libc_call
	@BUILD_DIR="$(abspath $(BUILD_DIR))" NODROP_REQUIRE_BUILT_KMODULE_ARTIFACT=1 \
		python3 -m unittest -q \
		scripts.tests.test_threadlet_lossless_safety.ThreadletLosslessSafetyTests.test_built_module_has_no_page_sized_static_percpu_builder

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
VM="$(VM)" VM_SNAPSHOT="$(VM_SNAPSHOT)" GUEST_USER="$(GUEST_USER)" LAB_ROOT="$(LAB_ROOT)" SSH_KEY="$(SSH_KEY)" \
VM_TIMEOUT="$(VM_TIMEOUT)" KEEP_VM_ON_FAILURE="$(KEEP_VM_ON_FAILURE)" \
BUILD_TYPE="$(BUILD_TYPE)" TARGET_UID="$(TARGET_UID)" DURATION_SEC="$(DURATION_SEC)" \
MONITOR_MT_ROUNDS="$(MONITOR_MT_ROUNDS)" MONITOR_MT_WRITES="$(MONITOR_MT_WRITES)" \
	MONITOR_MT_TIMEOUT_SEC="$(MONITOR_MT_TIMEOUT_SEC)" MONITOR_MT_READY_TIMEOUT_SEC="$(MONITOR_MT_READY_TIMEOUT_SEC)" \
	WATERMARK_TIMEOUT_SEC="$(WATERMARK_TIMEOUT_SEC)" WATERMARK_READY_TIMEOUT_SEC="$(WATERMARK_READY_TIMEOUT_SEC)" \
	RAW_OUTPUT_FAILURE_TIMEOUT_SEC="$(RAW_OUTPUT_FAILURE_TIMEOUT_SEC)" RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC="$(RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC)" \
	ARMED_STOP_PROBE_CALLS="$(ARMED_STOP_PROBE_CALLS)" ARMED_STOP_TIMEOUT_SEC="$(ARMED_STOP_TIMEOUT_SEC)" \
ARMED_STOP_READY_TIMEOUT_SEC="$(ARMED_STOP_READY_TIMEOUT_SEC)" \
DEMO_DURATION_SEC="$(DEMO_DURATION_SEC)" DEMO_HOLD_SEC="$(DEMO_HOLD_SEC)" \
FALCO_VERSION="$(FALCO_VERSION)" \
ALLOW_MODULE_RELOAD="$(ALLOW_MODULE_RELOAD)" BENCH_OUT="$(BENCH_OUT)" \
BENCH_REPEATS="$(BENCH_REPEATS)" BENCH_SEED="$(BENCH_SEED)" BENCH_VM_TIMEOUT="$(BENCH_VM_TIMEOUT)" \
BENCH_ACCEPTED_BASELINE="$(BENCH_ACCEPTED_BASELINE)" \
BENCH_WRITE_ACCEPTED_BASELINE="$(BENCH_WRITE_ACCEPTED_BASELINE)" BENCH_GOVERNOR="$(BENCH_GOVERNOR)" \
REMOTE_SHORT_TIMEOUT_SEC="$(REMOTE_SHORT_TIMEOUT_SEC)" REMOTE_LONG_TIMEOUT_SEC="$(REMOTE_LONG_TIMEOUT_SEC)" \
REMOTE_TRANSFER_TIMEOUT_SEC="$(REMOTE_TRANSFER_TIMEOUT_SEC)" RSYNC_IO_TIMEOUT_SEC="$(RSYNC_IO_TIMEOUT_SEC)" \
RAW_HOUSEKEEPING_TIMEOUT_SEC="$(RAW_HOUSEKEEPING_TIMEOUT_SEC)" \
	SYSDIG_VERSION="$(SYSDIG_VERSION)" SYSDIG_COMMIT="$(SYSDIG_COMMIT)" \
	SYSDIG_BENCH_ARTIFACT_DIR="$(SYSDIG_BENCH_ARTIFACT_DIR)" \
	SYSDIG_BENCH_MIN_FREE_GB="$(SYSDIG_BENCH_MIN_FREE_GB)" \
	SYSDIG_BENCH_RESULT_BUDGET_BYTES="$(SYSDIG_BENCH_RESULT_BUDGET_BYTES)" \
	SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES="$(SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES)" \
	SYSDIG_BENCH_RESERVE_BYTES="$(SYSDIG_BENCH_RESERVE_BYTES)" \
	CONTROLLED_TARGETED="$(CONTROLLED_TARGETED)" CONTROLLED_TARGETED_SMOKE="$(CONTROLLED_TARGETED_SMOKE)" \
	CONTROLLED_TARGETED_PROFILE="$(CONTROLLED_TARGETED_PROFILE)" \
	CONTROLLED_TARGETED_MODES="$(CONTROLLED_TARGETED_MODES)" \
	CONTROLLED_TARGETED_WORKLOADS="$(CONTROLLED_TARGETED_WORKLOADS)" \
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

demo-showcase:
	@$(call run_vm,demo-showcase)

monitor-mt-smoke:
	@$(call run_vm,monitor-mt-smoke)

watermark-smoke:
	@$(call run_vm,watermark-smoke)

raw-output-failure-smoke:
	@$(call run_vm,raw-output-failure-smoke)

armed-stop-smoke:
	@$(call run_vm,armed-stop-smoke)

xstate-smoke:
	@$(call run_vm,xstate-smoke)

sysdig-bench-provision sysdig-bench-smoke sysdig-bench sysdig-bench-formal bench-smoke bench: VM = nodrop-compare-68
sysdig-bench-provision sysdig-bench sysdig-bench-formal bench: VM_TIMEOUT = $(SYSDIG_BENCH_VM_TIMEOUT)

sysdig-bench-provision:
	@$(call run_vm,sysdig-bench-provision)

sysdig-bench-smoke:
	@$(call run_vm,sysdig-bench-smoke)

# Controlled targeted comparison.  These targets deliberately reuse the
# Sysdig provision/snapshot lifecycle, but the Guest runner selects the
# separate controlled-targeted suite and a fixed workload/mode contract.
sysdig-targeted-bench-smoke sysdig-targeted-bench: VM = nodrop-compare-68
sysdig-targeted-bench-smoke sysdig-targeted-bench: override CONTROLLED_TARGETED := 1
sysdig-targeted-bench-smoke sysdig-targeted-bench: override CONTROLLED_TARGETED_PROFILE := burst
sysdig-targeted-bench-smoke: override CONTROLLED_TARGETED_SMOKE := 1
sysdig-targeted-bench-smoke: override BENCH_REPEATS := 1
sysdig-targeted-bench: override CONTROLLED_TARGETED_SMOKE := 0
sysdig-targeted-bench: VM_TIMEOUT = $(SYSDIG_BENCH_VM_TIMEOUT)

sysdig-targeted-bench-smoke:
	@$(call run_vm,sysdig-bench-smoke)

sysdig-targeted-bench:
	@$(call run_vm,sysdig-bench-smoke)

# Normal-load controlled comparison.  The profile is locked separately from
# the historical burst target so evidence cannot be relabeled across tracks.
sysdig-targeted-normal-bench-smoke sysdig-targeted-normal-bench: VM = nodrop-compare-68
sysdig-targeted-normal-bench-smoke sysdig-targeted-normal-bench: override CONTROLLED_TARGETED := 1
sysdig-targeted-normal-bench-smoke sysdig-targeted-normal-bench: override CONTROLLED_TARGETED_PROFILE := normal-1k
sysdig-targeted-normal-bench-smoke: override CONTROLLED_TARGETED_SMOKE := 1
sysdig-targeted-normal-bench-smoke: override BENCH_REPEATS := 1
sysdig-targeted-normal-bench: override CONTROLLED_TARGETED_SMOKE := 0
sysdig-targeted-normal-bench: override BENCH_REPEATS := 10
sysdig-targeted-normal-bench: VM_TIMEOUT = $(SYSDIG_BENCH_VM_TIMEOUT)

sysdig-targeted-normal-bench-smoke:
	@$(call run_vm,sysdig-bench-smoke)

sysdig-targeted-normal-bench:
	@$(call run_vm,sysdig-bench-smoke)

# Higher-rate normal-load comparison.  Keep this as a distinct profile and
# entry point so its 5,000-event/s pacing contract cannot be relabeled as 1k.
sysdig-targeted-normal-5k-bench-smoke sysdig-targeted-normal-5k-bench: VM = nodrop-compare-68
sysdig-targeted-normal-5k-bench-smoke sysdig-targeted-normal-5k-bench: override CONTROLLED_TARGETED := 1
sysdig-targeted-normal-5k-bench-smoke sysdig-targeted-normal-5k-bench: override CONTROLLED_TARGETED_PROFILE := normal-5k
sysdig-targeted-normal-5k-bench-smoke: override CONTROLLED_TARGETED_SMOKE := 1
sysdig-targeted-normal-5k-bench-smoke: override BENCH_REPEATS := 1
sysdig-targeted-normal-5k-bench: override CONTROLLED_TARGETED_SMOKE := 0
sysdig-targeted-normal-5k-bench: override BENCH_REPEATS := 10
sysdig-targeted-normal-5k-bench: VM_TIMEOUT = $(SYSDIG_BENCH_VM_TIMEOUT)

sysdig-targeted-normal-5k-bench-smoke:
	@$(call run_vm,sysdig-bench-smoke)

sysdig-targeted-normal-5k-bench:
	@$(call run_vm,sysdig-bench-smoke)

sysdig-bench:
	@$(call run_vm,sysdig-bench-formal)

# Internal/compatibility spelling retained for direct callers while the public
# suite-specific entry point remains `make sysdig-bench`.
sysdig-bench-formal: sysdig-bench

bench-smoke:
	@printf '%s\n' 'warning: make bench-smoke is deprecated; use make sysdig-bench-smoke' >&2
	@$(MAKE) sysdig-bench-smoke VM="$(VM)"

bench:
	@printf '%s\n' 'warning: make bench is deprecated; use make sysdig-bench' >&2
	@$(MAKE) sysdig-bench VM="$(VM)" BENCH_REPEATS="$(BENCH_REPEATS)" BENCH_SEED="$(BENCH_SEED)"

results-publish:
	@test -n "$(INTERNAL_SERIES)" || { echo 'INTERNAL_SERIES is required' >&2; exit 2; }
	@test -n "$(SYSDIG_SERIES)" || { echo 'SYSDIG_SERIES is required' >&2; exit 2; }
	@python3 ./scripts/dev/public_results.py publish \
		--internal-series "$(INTERNAL_SERIES)" \
		--sysdig-series "$(SYSDIG_SERIES)"

results-check:
	@python3 ./scripts/dev/public_results.py check

lua-bench-smoke:
	@$(call run_vm,lua-bench-smoke)

lua-bench:
	@$(call run_vm,lua-bench)

# Internal Host-side acceptance target. Intentionally omitted from help.
lua-bench-noise-smoke:
	@$(call run_vm,lua-bench-noise-smoke)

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
	@DOCKER_DAEMON_PROXY=1 ./scripts/lab/provision-observability-guest.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DURATION_SEC=$(DURATION_SEC) NODROP_BPF_MAINTENANCE_WINDOW=$(ALLOW_MODULE_RELOAD) \
		./observability/run_runtime_acceptance.sh

guest-demo-showcase: guest-build
	@./scripts/lab/guest-guard.sh
	@DOCKER_DAEMON_PROXY=1 ./scripts/lab/provision-observability-guest.sh
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		DEMO_HOLD_SEC=$(DEMO_HOLD_SEC) NODROP_BPF_MAINTENANCE_WINDOW=$(ALLOW_MODULE_RELOAD) \
		./observability/run_showcase.sh

guest-monitor-mt-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_monitor_mt_target -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		MONITOR_MT_ROUNDS=$(MONITOR_MT_ROUNDS) MONITOR_MT_WRITES=$(MONITOR_MT_WRITES) \
		MONITOR_MT_TIMEOUT_SEC=$(MONITOR_MT_TIMEOUT_SEC) \
		MONITOR_MT_READY_TIMEOUT_SEC=$(MONITOR_MT_READY_TIMEOUT_SEC) \
		NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/monitor-mt-smoke.sh

guest-watermark-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_watermark_target -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		WATERMARK_TIMEOUT_SEC=$(WATERMARK_TIMEOUT_SEC) \
		WATERMARK_READY_TIMEOUT_SEC=$(WATERMARK_READY_TIMEOUT_SEC) \
		NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/watermark-smoke.sh

guest-raw-output-failure-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_watermark_target -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		RAW_OUTPUT_FAILURE_TIMEOUT_SEC=$(RAW_OUTPUT_FAILURE_TIMEOUT_SEC) \
		RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC=$(RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC) \
		./scripts/dev/raw-output-failure-smoke.sh

guest-armed-stop-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_armed_stop_target -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		ARMED_STOP_PROBE_CALLS=$(ARMED_STOP_PROBE_CALLS) \
		ARMED_STOP_TIMEOUT_SEC=$(ARMED_STOP_TIMEOUT_SEC) \
		ARMED_STOP_READY_TIMEOUT_SEC=$(ARMED_STOP_READY_TIMEOUT_SEC) \
		NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/armed-stop-smoke.sh

guest-xstate-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) \
		--target nodrop_watermark_target nodrop_armed_stop_target -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) TARGET_UID=$(TARGET_UID) \
		WATERMARK_TIMEOUT_SEC=$(WATERMARK_TIMEOUT_SEC) \
		WATERMARK_READY_TIMEOUT_SEC=$(WATERMARK_READY_TIMEOUT_SEC) \
		ARMED_STOP_PROBE_CALLS=$(ARMED_STOP_PROBE_CALLS) \
		ARMED_STOP_TIMEOUT_SEC=$(ARMED_STOP_TIMEOUT_SEC) \
		ARMED_STOP_READY_TIMEOUT_SEC=$(ARMED_STOP_READY_TIMEOUT_SEC) \
		NODROP_BPF_ALLOW_MODULE_RELOAD=$(ALLOW_MODULE_RELOAD) \
		./scripts/dev/xstate-smoke.sh

guest-sysdig-bench-provision:
	@./scripts/lab/guest-guard.sh
	@./scripts/lab/provision-sysdig-bench.sh build --output "$(BENCH_OUT)" --jobs "$$(nproc)"

guest-sysdig-bench-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@./scripts/lab/provision-sysdig-bench.sh verify --bundle "$(SYSDIG_BENCH_ARTIFACT_DIR)"
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_common_event_oracle nodrop_pwrite_bench -j"$$(nproc)"
	@set -e; \
	common_args=( \
		--case-retries 0 \
		--seed "$(BENCH_SEED)" --build-dir "$(abspath $(BUILD_DIR))" \
			--out-dir "$(BENCH_OUT)" --performance-vm-name nodrop-compare-68 \
			--source-commit "$(NODROP_BPF_SOURCE_COMMIT)" \
			--source-dirty "$(NODROP_BPF_SOURCE_DIRTY)" \
			--source-snapshot-sha256 "$(NODROP_BPF_SOURCE_SNAPSHOT_SHA256)" \
			--host-environment "$(BENCH_HOST_ENVIRONMENT)" \
		--sysdig-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/sysdig" \
		--sysdig-kmod-ko "$(SYSDIG_BENCH_ARTIFACT_DIR)/scap.ko" \
		--sysdig-artifact-manifest "$(SYSDIG_BENCH_ARTIFACT_DIR)/manifest.json" \
		--nginx-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/nginx" \
		--nginx-html "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/nginx-html" \
		--wrk-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/wrk" \
		--redis-server "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/redis-server" \
		--redis-benchmark "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/redis-benchmark" \
		--common-event-oracle-bin "$(abspath $(BUILD_DIR))/scripts/tests/nodrop_common_event_oracle" \
		--pwrite-bench-bin "$(abspath $(BUILD_DIR))/scripts/tests/nodrop_pwrite_bench" \
		--strict-invariants \
	); \
	if [[ "$(CONTROLLED_TARGETED)" == "1" ]]; then \
		suite_args=( \
			--suite controlled-targeted \
			--repeats "$(BENCH_REPEATS)" \
			--oracle-profile "$(CONTROLLED_TARGETED_PROFILE)" \
			--modes "$(CONTROLLED_TARGETED_MODES)" \
			--workloads "$(CONTROLLED_TARGETED_WORKLOADS)" \
		); \
		if [[ "$(CONTROLLED_TARGETED_SMOKE)" == "1" ]]; then suite_args+=(--smoke); fi; \
		if [[ "$(CONTROLLED_TARGETED_PROFILE)" == "normal-1k" ]]; then \
			if [[ "$(CONTROLLED_TARGETED_SMOKE)" == "1" ]]; then \
				suite_args+=(--oracle-threads 1 --oracle-events-per-thread 100 --oracle-interval-us 1000); \
			else \
				suite_args+=(--oracle-threads 1 --oracle-events-per-thread 60000 --oracle-interval-us 1000); \
			fi; \
		elif [[ "$(CONTROLLED_TARGETED_PROFILE)" == "normal-5k" ]]; then \
			if [[ "$(CONTROLLED_TARGETED_SMOKE)" == "1" ]]; then \
				suite_args+=(--oracle-threads 1 --oracle-events-per-thread 300 --oracle-interval-us 200); \
			else \
				suite_args+=(--oracle-threads 1 --oracle-events-per-thread 300000 --oracle-interval-us 200); \
			fi; \
		elif [[ "$(CONTROLLED_TARGETED_SMOKE)" == "1" ]]; then \
			suite_args+=(--oracle-threads 2 --oracle-events-per-thread 100); \
		else \
			suite_args+=(--oracle-threads 4 --oracle-events-per-thread 10000); \
		fi; \
	else \
		suite_args=( \
			--suite sysdig-comparison --smoke --repeats 1 \
			--modes "$(SYSDIG_BENCH_SMOKE_MODES)" \
			--workloads "$(SYSDIG_BENCH_SMOKE_WORKLOADS)" \
			--oracle-threads 2 --oracle-events-per-thread 100 \
		); \
	fi; \
	python3 ./scripts/tests/unified_capture_bench.py "$${suite_args[@]}" "$${common_args[@]}"

guest-sysdig-bench-formal: guest-build
	@./scripts/lab/guest-guard.sh
	@./scripts/lab/provision-sysdig-bench.sh verify --bundle "$(SYSDIG_BENCH_ARTIFACT_DIR)"
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_common_event_oracle nodrop_pwrite_bench -j"$$(nproc)"
	@python3 ./scripts/tests/unified_capture_bench.py \
		--suite sysdig-comparison --repeats $(BENCH_REPEATS) --case-retries 0 \
		--seed $(BENCH_SEED) --build-dir $(abspath $(BUILD_DIR)) \
		--out-dir "$(BENCH_OUT)" --performance-vm-name nodrop-compare-68 \
		--noise-restore-mode host-clean-snapshot \
		--source-commit "$(NODROP_BPF_SOURCE_COMMIT)" \
		--source-dirty "$(NODROP_BPF_SOURCE_DIRTY)" \
		--source-snapshot-sha256 "$(NODROP_BPF_SOURCE_SNAPSHOT_SHA256)" \
		--host-environment "$(BENCH_HOST_ENVIRONMENT)" \
		--min-free-gb $(SYSDIG_BENCH_MIN_FREE_GB) \
		--sysdig-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/sysdig" \
		--sysdig-kmod-ko "$(SYSDIG_BENCH_ARTIFACT_DIR)/scap.ko" \
		--sysdig-artifact-manifest "$(SYSDIG_BENCH_ARTIFACT_DIR)/manifest.json" \
		--nginx-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/nginx" \
		--nginx-html "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/nginx-html" \
		--wrk-bin "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/wrk" \
		--redis-server "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/redis-server" \
		--redis-benchmark "$(SYSDIG_BENCH_ARTIFACT_DIR)/workloads/redis-benchmark" \
		--common-event-oracle-bin "$(abspath $(BUILD_DIR))/scripts/tests/nodrop_common_event_oracle" \
		--pwrite-bench-bin "$(abspath $(BUILD_DIR))/scripts/tests/nodrop_pwrite_bench" \
		--oracle-threads 4 --oracle-events-per-thread 10000 --strict-invariants

guest-bench-smoke: guest-sysdig-bench-smoke

guest-bench: guest-sysdig-bench-formal

guest-lua-bench-smoke: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_io_bench latency_isolation -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) BENCH_REPEATS=1 BENCH_SEED=$(BENCH_SEED) \
		LUA_BENCH_SMOKE_OUT="$(BENCH_OUT)" ./scripts/dev/bench-lua-smoke.sh

guest-lua-bench: guest-build
	@./scripts/lab/guest-guard.sh
	@cmake --build $(abspath $(BUILD_DIR)) --target nodrop_io_bench latency_isolation -j"$$(nproc)"
	@BUILD_DIR=$(abspath $(BUILD_DIR)) BENCH_REPEATS=$(BENCH_REPEATS) BENCH_SEED=$(BENCH_SEED) \
		BENCH_OUT="$(BENCH_OUT)" BENCH_ACCEPTED_BASELINE="$(BENCH_ACCEPTED_BASELINE)" \
		BENCH_WRITE_ACCEPTED_BASELINE="$(BENCH_WRITE_ACCEPTED_BASELINE)" \
		BENCH_HOST_ENVIRONMENT="$(BENCH_HOST_ENVIRONMENT)" ./scripts/dev/bench-lua.sh

# Internal Guest-only acceptance target. It deliberately does not build or run
# the benchmark matrix; the Host owns the clean-snapshot restoration.
guest-lua-bench-noise-smoke:
	@./scripts/lab/guest-guard.sh
	@python3 ./scripts/lab/guest-noise-control-smoke.py run \
		--evidence "$(BENCH_OUT)/guest-noise-control.json"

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
