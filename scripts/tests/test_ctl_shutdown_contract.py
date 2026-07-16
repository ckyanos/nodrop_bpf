#!/usr/bin/env python3
"""Regression coverage for collector ownership, start arguments, and completion proof."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
CTL_SOURCE = ROOT / "scripts/ctrl/nodrop_bpf_ctl.c"
USER_SOURCE = ROOT / "user/nodrop.c"


VALID_RECEIPT = """\
schema=nodrop.collector.completion/v1
run_id={run_id}
status=success
ebpf_seen=1
ebpf_emitted=1
ebpf_dropped=0
ebpf_skipped=0
ebpf_filtered=0
ebpf_attach_fail=0
threadlet_seen=1
threadlet_emitted=1
threadlet_dropped=0
threadlet_skipped=0
threadlet_filtered=0
threadlet_active_threads=0
threadlet_invariant_violation=0
threadlet_flush_stop=1
enabled=0
runtime_state=0
nodrop_bpf_gate=0
active_threads=0
"""


class CtlShutdownContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = CTL_SOURCE.read_text(encoding="utf-8")
        cls.user_source = USER_SOURCE.read_text(encoding="utf-8")
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.helper = Path(cls.tempdir.name) / "ctl-contract-helper"
        helper_source = Path(cls.tempdir.name) / "ctl-contract-helper.c"
        helper_source.write_text(
            textwrap.dedent(
                f"""
                #define main nodrop_bpf_ctl_entry
                #include \"{CTL_SOURCE}\"
                #undef main

                int main(int argc, char **argv)
                {{
                    uint64_t ticks = 0;
                    char state = 0;

                    if(argc < 2) {{
                        return 2;
                    }}
                    if(strcmp(argv[1], "identity") == 0) {{
                        if(read_process_identity(getpid(), &ticks, &state) != 0 ||
                           ticks == 0 || state == 'Z') {{
                            return 3;
                        }}
                        if(collector_identity_state(getpid(), ticks) != 1) {{
                            return 4;
                        }}
                        if(collector_identity_state(getpid(), ticks + 1) !=
                           NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH) {{
                            return 5;
                        }}
                        return 0;
                    }}
                    if(strcmp(argv[1], "receipt") == 0 && argc == 4) {{
                        struct ctl_state_file ctl_state = {{}};

                        snprintf(ctl_state.run_id, sizeof(ctl_state.run_id), "%s", argv[3]);
                        snprintf(ctl_state.completion_receipt,
                                 sizeof(ctl_state.completion_receipt),
                                 "%s",
                                 argv[2]);
                        return verify_collector_completion(&ctl_state) == 0 ? 0 : 6;
                    }}
                    if(strcmp(argv[1], "parse-uid") == 0 && argc == 3) {{
                        struct ctl_config cfg;
                        char *parse_argv[] = {{
                            "nodrop_bpf_ctl", "start", "--mode", "global",
                            "--uid", argv[2], NULL,
                        }};

                        init_default_config(&cfg);
                        if(parse_start_args(6, parse_argv, &cfg) != 0) {{
                            return 7;
                        }}
                        printf("%u %u\\n", cfg.target_uid,
                               cfg.target_uid_set ? 1U : 0U);
                        return 0;
                    }}
                    if(strcmp(argv[1], "default-uid") == 0 && argc == 2) {{
                        struct ctl_config cfg;

                        init_default_config(&cfg);
                        printf("%u %u\\n", cfg.target_uid,
                               cfg.target_uid_set ? 1U : 0U);
                        return 0;
                    }}
                    if(strcmp(argv[1], "parse-snaplen") == 0 && argc == 3) {{
                        struct ctl_config cfg;
                        char *parse_argv[] = {{
                            "nodrop_bpf_ctl", "start", "--mode", "global",
                            "--data-snaplen", argv[2], NULL,
                        }};

                        init_default_config(&cfg);
                        if(parse_start_args(6, parse_argv, &cfg) != 0) {{
                            return 11;
                        }}
                        printf("%u %u\\n", cfg.data_snaplen,
                               cfg.data_snaplen_set ? 1U : 0U);
                        return 0;
                    }}
                    if(strcmp(argv[1], "default-snaplen") == 0 && argc == 2) {{
                        struct ctl_config cfg;

                        init_default_config(&cfg);
                        printf("%u %u\\n", cfg.data_snaplen,
                               cfg.data_snaplen_set ? 1U : 0U);
                        return 0;
                    }}
                    if(strcmp(argv[1], "spawn-argv") == 0 && argc == 5) {{
                        static const char run_id[] =
                            "0123456789abcdef0123456789abcdef";
                        struct ctl_config cfg;
                        pid_t child;
                        int status = 0;

                        init_default_config(&cfg);
                        cfg.mode = NODROP_BPF_MODE_GLOBAL;
                        if(strcmp(argv[4], "-") != 0) {{
                            char *parse_argv[] = {{
                                "nodrop_bpf_ctl", "start", "--mode", "global",
                                "--data-snaplen", argv[4], NULL,
                            }};

                            if(parse_start_args(6, parse_argv, &cfg) != 0) {{
                                return 12;
                            }}
                        }}
                        snprintf(cfg.nodrop_bin, sizeof(cfg.nodrop_bin),
                                 "%s", argv[2]);
                        snprintf(cfg.log_file, sizeof(cfg.log_file),
                                 "%s", argv[3]);
                        child = daemon_spawn_collector(&cfg, run_id, "/tmp/unused");
                        if(child <= 0) {{
                            return 13;
                        }}
                        while(waitpid(child, &status, 0) < 0) {{
                            if(errno != EINTR) {{
                                return 14;
                            }}
                        }}
                        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 15;
                    }}
                    if(strcmp(argv[1], "spawn-explicit-contract") == 0 && argc == 4) {{
                        static const char run_id[] =
                            "0123456789abcdef0123456789abcdef";
                        char *parse_argv[] = {{
                            "nodrop_bpf_ctl", "start", "--mode", "global",
                            "--uid", "all", "--ring-size-mb", "8",
                            "--data-snaplen", "80", NULL,
                        }};
                        struct ctl_config cfg;
                        pid_t child;
                        int status = 0;

                        init_default_config(&cfg);
                        if(parse_start_args(10, parse_argv, &cfg) != 0) {{
                            return 16;
                        }}
                        snprintf(cfg.nodrop_bin, sizeof(cfg.nodrop_bin),
                                 "%s", argv[2]);
                        snprintf(cfg.log_file, sizeof(cfg.log_file),
                                 "%s", argv[3]);
                        child = daemon_spawn_collector(&cfg, run_id, "/tmp/unused");
                        if(child <= 0) {{
                            return 17;
                        }}
                        while(waitpid(child, &status, 0) < 0) {{
                            if(errno != EINTR) {{
                                return 18;
                            }}
                        }}
                        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 19;
                    }}
                    if(strcmp(argv[1], "effective-uid") == 0 && argc == 4) {{
                        struct ctl_config cfg;

                        init_default_config(&cfg);
                        if(strcmp(argv[2], "-") != 0) {{
                            snprintf(cfg.target_comm, sizeof(cfg.target_comm),
                                     "%s", argv[2]);
                        }}
                        if(strcmp(argv[3], "-") != 0) {{
                            if(parse_uid(argv[3], &cfg.target_uid) != 0) {{
                                return 10;
                            }}
                            cfg.target_uid_set = true;
                        }}
                        printf("%u\\n", effective_target_uid(&cfg));
                        return 0;
                    }}
                    if(strcmp(argv[1], "state-roundtrip") == 0 && argc == 4) {{
                        struct ctl_state_file before = {{}};
                        struct ctl_state_file after = {{}};

                        before.target_uid = (uint32_t)strtoul(argv[3], NULL, 10);
                        if(write_state_file(argv[2], &before) != 0 ||
                           read_state_file(argv[2], &after) != 0) {{
                            return 8;
                        }}
                        printf("%u\\n", after.target_uid);
                        return 0;
                    }}
                    if(strcmp(argv[1], "state-read") == 0 && argc == 3) {{
                        struct ctl_state_file ctl_state = {{}};

                        if(read_state_file(argv[2], &ctl_state) != 0) {{
                            return 9;
                        }}
                        printf("%u\\n", ctl_state.target_uid);
                        return 0;
                    }}
                    if(strcmp(argv[1], "status-json") == 0 && argc == 3) {{
                        return do_status(argv[2], true);
                    }}
                    if(strcmp(argv[1], "status-text") == 0 && argc == 3) {{
                        return do_status(argv[2], false);
                    }}
                    return 2;
                }}
                """
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "cc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                "-I",
                str(ROOT / "include"),
                "-I",
                str(ROOT / "include/nodrop_bpf"),
                str(helper_source),
                "-o",
                str(cls.helper),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        cls.fake_collector = Path(cls.tempdir.name) / "fake-collector"
        fake_collector_source = Path(cls.tempdir.name) / "fake-collector.c"
        fake_collector_source.write_text(
            textwrap.dedent(
                """
                #include <stdio.h>
                #include <stdlib.h>
                #include <string.h>

                int main(int argc, char **argv)
                {
                    const char *capture_path = getenv("CTL_ARGV_CAPTURE");
                    const char *environment_path = getenv("CTL_ENV_CAPTURE");
                    static const char *const cleared[] = {
                        "NODROP_TARGET_PID",
                        "NODROP_TARGET_TID",
                        "NODROP_TARGET_UID",
                        "NODROP_DATA_SNAPLEN",
                        "NODROP_THREAD_RING_SIZE_MB",
                        "NODROP_STATS_FILE",
                        "NODROP_BPF_IOCTL",
                    };
                    FILE *fp;

                    if(!capture_path) {
                        return 2;
                    }
                    fp = fopen(capture_path, "w");
                    if(!fp) {
                        return 3;
                    }
                    for(int i = 0; i < argc; ++i) {
                        if(fprintf(fp, "%s\\n", argv[i]) < 0) {
                            fclose(fp);
                            return 4;
                        }
                    }
                    if(fclose(fp) != 0) {
                        return 5;
                    }
                    if(environment_path) {
                        const char *run_id = getenv("NODROP_RUN_ID");
                        const char *receipt = getenv("NODROP_COMPLETION_RECEIPT");

                        fp = fopen(environment_path, "w");
                        if(!fp) {
                            return 6;
                        }
                        for(size_t i = 0; i < sizeof(cleared) / sizeof(cleared[0]); ++i) {
                            const char *value = getenv(cleared[i]);

                            if(fprintf(fp, "%s=%s\\n", cleared[i],
                                       value ? value : "<unset>") < 0) {
                                fclose(fp);
                                return 7;
                            }
                        }
                        if(fprintf(fp, "NODROP_RUN_ID=%s\\n",
                                   run_id ? run_id : "<unset>") < 0 ||
                           fprintf(fp, "NODROP_COMPLETION_RECEIPT=%s\\n",
                                   receipt ? receipt : "<unset>") < 0) {
                            fclose(fp);
                            return 8;
                        }
                        if(fclose(fp) != 0) {
                            return 9;
                        }
                    }
                    return 0;
                }
                """
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "cc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                str(fake_collector_source),
                "-o",
                str(cls.fake_collector),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        cls.user_helper = Path(cls.tempdir.name) / "nodrop-uid-helper"
        user_helper_source = Path(cls.tempdir.name) / "nodrop-uid-helper.c"
        uid_functions = cls.user_source[
            cls.user_source.index("static int parse_cli_u32") : cls.user_source.index(
                "static int is_power_of_two_u32"
            )
        ]
        user_helper_source.write_text(
            textwrap.dedent(
                f"""
                #include <errno.h>
                #include <stdint.h>
                #include <stdio.h>
                #include <stdlib.h>
                #include <string.h>

                #define NOD_BPF_BOOTSTRAP_UID_UNSET ((unsigned int)-1)

                {uid_functions}

                int main(int argc, char **argv)
                {{
                    uint32_t uid = 0;
                    char scope[32] = {{}};

                    if(argc != 2 || parse_cli_uid(argv[1], &uid) != 0) {{
                        return 3;
                    }}
                    printf("%u %s\\n", uid,
                           format_uid_scope(uid, scope, sizeof(scope)));
                    return 0;
                }}
                """
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "cc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                str(user_helper_source),
                "-o",
                str(cls.user_helper),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def run_helper(self, *args: str, expected: int = 0) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(self.helper), *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def collector_argv(self, snaplen: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            capture_path = Path(tmp) / "collector.argv"
            log_path = Path(tmp) / "collector.log"
            env = os.environ.copy()
            env["CTL_ARGV_CAPTURE"] = str(capture_path)
            result = subprocess.run(
                [
                    str(self.helper),
                    "spawn-argv",
                    str(self.fake_collector),
                    str(log_path),
                    snaplen,
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(capture_path.is_file())
            return capture_path.read_text(encoding="utf-8").splitlines()

    def run_user_helper(
        self, value: str, expected: int = 0
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(self.user_helper), value],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def test_live_pid_requires_matching_start_ticks(self) -> None:
        self.run_helper("identity")

    def test_matching_receipt_and_absent_kernel_pass(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            receipt.write_text(VALID_RECEIPT.format(run_id=run_id), encoding="utf-8")
            self.run_helper("receipt", str(receipt), run_id)

    def test_receipt_run_id_and_conservation_are_mandatory(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            receipt.write_text(VALID_RECEIPT.format(run_id="f" * 32), encoding="utf-8")
            self.run_helper("receipt", str(receipt), run_id, expected=6)
            receipt.write_text(
                VALID_RECEIPT.format(run_id=run_id).replace("ebpf_emitted=1", "ebpf_emitted=0"),
                encoding="utf-8",
            )
            self.run_helper("receipt", str(receipt), run_id, expected=6)

    def test_receipt_rejects_missing_duplicate_and_unknown_fields(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        valid = VALID_RECEIPT.format(run_id=run_id)
        variants = (
            valid.replace("\nactive_threads=0\n", "\n", 1),
            valid + "enabled=0\n",
            valid + "unexpected=1\n",
        )
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            for content in variants:
                receipt.write_text(content, encoding="utf-8")
                self.run_helper("receipt", str(receipt), run_id, expected=6)

    def test_stop_requires_identity_receipt_and_disabled_kernel_before_unlink(self) -> None:
        stop_start = self.source.index("static int do_stop")
        stop_end = self.source.index("static const char *lua_state_label", stop_start)
        body = self.source[stop_start:stop_end]
        self.assertIn("collector_identity_state", body)
        self.assertIn("request_collector_stop", body)
        self.assertLess(body.index("verify_collector_completion"), body.index("unlink(state_file)"))
        self.assertIn("state preserved", body)
        self.assertNotIn("SIGKILL", body)

    def test_stale_cleanup_propagates_ioctl_failures_and_postconditions(self) -> None:
        start = self.source.index("static int stale_cleanup_runtime")
        end = self.source.index("static int request_collector_stop", start)
        body = self.source[start:end]
        self.assertIn("STOP_RECORDING failed", body)
        self.assertIn("NODROP_BPF_DISABLE failed", body)
        self.assertIn("post-cleanup NODROP_BPF_QUERY failed", body)
        self.assertIn("status.runtime_state != NODROP_BPF_RUNTIME_DISABLED", body)
        self.assertNotIn("(void)ioctl", body)

    def test_start_uses_one_collector_owner_and_records_receipt_identity(self) -> None:
        start = self.source.index("static int do_start")
        end = self.source.index("static int do_stop", start)
        body = self.source[start:end]
        self.assertNotIn("NOD_IOCTL_NODROP_BPF_ENABLE", body)
        self.assertNotIn("NOD_IOCTL_START_RECORDING", body)
        self.assertIn("generate_run_id", body)
        self.assertIn("completion_receipt", body)
        self.assertLess(body.index("write_state_file"), body.index("query_runtime_status(&gate_status"))

    def test_nodrop_uid_parser_accepts_all_and_numeric_scope(self) -> None:
        self.assertEqual(
            self.run_user_helper("all").stdout.strip(), "4294967295 all"
        )
        self.assertEqual(self.run_user_helper("1000").stdout.strip(), "1000 1000")
        self.run_user_helper("4294967296", expected=3)
        self.run_user_helper("ALL", expected=3)

    def test_ctl_uid_parser_defaults_to_1000_and_accepts_all(self) -> None:
        self.assertEqual(self.run_helper("default-uid").stdout.strip(), "1000 0")
        self.assertEqual(
            self.run_helper("parse-uid", "1001").stdout.strip(), "1001 1"
        )
        self.assertEqual(
            self.run_helper("parse-uid", "all").stdout.strip(), "4294967295 1"
        )
        self.run_helper("parse-uid", "4294967296", expected=7)

    def test_ctl_data_snaplen_parser_accepts_only_zero_through_eighty(self) -> None:
        self.assertEqual(
            self.run_helper("default-snaplen").stdout.strip(), "80 0"
        )
        self.assertEqual(
            self.run_helper("parse-snaplen", "0").stdout.strip(), "0 1"
        )
        self.assertEqual(
            self.run_helper("parse-snaplen", "80").stdout.strip(), "80 1"
        )
        self.run_helper("parse-snaplen", "81", expected=11)
        self.run_helper("parse-snaplen", "-1", expected=11)

    def test_ctl_forwards_only_explicit_data_snaplen_to_collector(self) -> None:
        omitted = self.collector_argv("-")
        self.assertNotIn("--data-snaplen", omitted)

        for value in ("0", "80"):
            forwarded = self.collector_argv(value)
            flag_index = forwarded.index("--data-snaplen")
            self.assertEqual(forwarded[flag_index + 1], value)
            self.assertEqual(forwarded.count("--data-snaplen"), 1)

        self.assertIn("--data-snaplen N", self.source)

    def test_ctl_omitted_uid_preserves_legacy_selector_semantics(self) -> None:
        self.assertEqual(
            self.run_helper("effective-uid", "-", "-").stdout.strip(), "1000"
        )
        self.assertEqual(
            self.run_helper(
                "effective-uid", "nodrop_io_bench", "-"
            ).stdout.strip(),
            "4294967295",
        )
        self.assertEqual(
            self.run_helper(
                "effective-uid", "nodrop_io_bench", "1001"
            ).stdout.strip(),
            "1001",
        )

    def test_target_uid_state_round_trip_and_legacy_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "ctl.state"
            self.assertEqual(
                self.run_helper(
                    "state-roundtrip", str(state_file), "4294967295"
                ).stdout.strip(),
                "4294967295",
            )
            self.assertIn("target_uid=4294967295\n", state_file.read_text())

            state_file.write_text(
                "collector_pid=999999\nmode=2\ntarget_pid=0\n", encoding="utf-8"
            )
            self.assertEqual(
                self.run_helper("state-read", str(state_file)).stdout.strip(), "1000"
            )

    def test_status_surfaces_effective_uid_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "ctl.state"
            state_file.write_text(
                "collector_pid=999999\n"
                "collector_start_ticks=1\n"
                "mode=2\n"
                "target_pid=0\n"
                "target_uid=4294967295\n",
                encoding="utf-8",
            )
            json_result = self.run_helper("status-json", str(state_file))
            status = json.loads(json_result.stdout)
            self.assertEqual(status["target_uid"], 4294967295)
            self.assertEqual(status["uid_scope"], "all")

            text_result = self.run_helper("status-text", str(state_file))
            self.assertIn("target_uid=4294967295 uid_scope=all", text_result.stdout)

    def test_ctl_passes_uid_scope_to_collector(self) -> None:
        start = self.source.index("static int daemon_spawn_collector")
        end = self.source.index("static int stale_cleanup_runtime", start)
        body = self.source[start:end]
        self.assertIn('args[idx++] = "--uid";', body)
        self.assertIn("args[idx++] = (char *)uid_arg;", body)
        self.assertIn("if(cfg->target_uid_set)", body)
        self.assertIn("format_uid_scope(cfg->target_uid", body)
        self.assertIn("--uid all|N", self.source)
        self.assertIn("--uid all|N", self.user_source)

    def test_collector_exec_clears_inherited_configuration_environment(self) -> None:
        forbidden = {
            "NODROP_TARGET_PID": "4242",
            "NODROP_TARGET_TID": "4243",
            "NODROP_TARGET_UID": "7",
            "NODROP_DATA_SNAPLEN": "1",
            "NODROP_THREAD_RING_SIZE_MB": "64",
            "NODROP_STATS_FILE": "/tmp/poisoned-stats",
            "NODROP_BPF_IOCTL": "/tmp/poisoned-ioctl",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            argv_path = root / "collector.argv"
            environment_path = root / "collector.env"
            log_path = root / "collector.log"
            env = os.environ.copy()
            env.update(forbidden)
            env.update(
                {
                    "NODROP_RUN_ID": "poisoned-run-id",
                    "NODROP_COMPLETION_RECEIPT": "/tmp/poisoned-receipt",
                    "CTL_ARGV_CAPTURE": str(argv_path),
                    "CTL_ENV_CAPTURE": str(environment_path),
                }
            )
            result = subprocess.run(
                [
                    str(self.helper),
                    "spawn-explicit-contract",
                    str(self.fake_collector),
                    str(log_path),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            collector_argv = argv_path.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("--pid", collector_argv)
            self.assertNotIn("--tid", collector_argv)
            self.assertNotIn("--comm", collector_argv)
            self.assertEqual(
                collector_argv[collector_argv.index("--uid") + 1], "all"
            )
            self.assertEqual(
                collector_argv[collector_argv.index("--data-snaplen") + 1],
                "80",
            )
            self.assertEqual(
                collector_argv[
                    collector_argv.index("--thread-ring-size-mb") + 1
                ],
                "8",
            )

            collector_env = dict(
                line.split("=", 1)
                for line in environment_path.read_text(
                    encoding="utf-8"
                ).splitlines()
            )
            for name in forbidden:
                self.assertEqual(collector_env[name], "<unset>")
            self.assertEqual(
                collector_env["NODROP_RUN_ID"],
                "0123456789abcdef0123456789abcdef",
            )
            self.assertEqual(
                collector_env["NODROP_COMPLETION_RECEIPT"], "/tmp/unused"
            )


if __name__ == "__main__":
    unittest.main()
