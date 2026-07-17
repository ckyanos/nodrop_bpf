#!/usr/bin/env python3

import hashlib
import importlib.util
import io
import json
import errno
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest import mock


TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

import sysdig_comparison_suite as suite
from unified_capture_bench import parse_args as parse_unified_args

VALIDATOR_PATH = TEST_DIR.parent / "lab" / "validate-benchmark-baseline.py"
VALIDATOR_SPEC = importlib.util.spec_from_file_location(
    "nodrop_sysdig_provision_validator", VALIDATOR_PATH
)
assert VALIDATOR_SPEC is not None and VALIDATOR_SPEC.loader is not None
validator = importlib.util.module_from_spec(VALIDATOR_SPEC)
sys.modules[VALIDATOR_SPEC.name] = validator
VALIDATOR_SPEC.loader.exec_module(validator)


class SysdigComparisonParserTests(unittest.TestCase):
    def test_capture_commands_are_global_unfiltered_and_uncompressed(self):
        capture = Path("/tmp/result.scap")
        kmod = suite.sysdig_capture_command(Path("/usr/bin/sysdig"), "sysdig-kmod", capture)
        modern = suite.sysdig_capture_command(
            Path("/usr/bin/sysdig"), "sysdig-modern-bpf", capture
        )
        self.assertEqual(kmod, ["/usr/bin/sysdig", "-v", "-s", "80", "-w", str(capture)])
        self.assertEqual(
            modern,
            ["/usr/bin/sysdig", "--modern-bpf", "-v", "-s", "80", "-w", str(capture)],
        )
        for command in (kmod, modern):
            self.assertNotIn("-z", command)
            self.assertNotIn("-C", command)
            self.assertNotIn("--bpf", command)

    def test_guest_egress_nft_script_is_dedicated_and_fail_closed(self):
        ssh = suite._parse_ssh_connection(
            "192.0.2.1 54321 192.0.2.2 22"
        )
        script = suite.guest_egress_nft_script(
            "20260715T000000Z-f0ff224", ssh
        )
        self.assertIn(
            "add table inet nodrop_bench_offline", script
        )
        self.assertIn(
            "type filter hook output priority -150; policy drop", script
        )
        self.assertIn('oifname "lo" counter accept', script)
        self.assertIn(
            "ip saddr 192.0.2.2 ip daddr 192.0.2.1 tcp sport 22 "
            "ct state established,related counter accept",
            script,
        )
        self.assertIn(
            "counter name blocked_ipv4 reject with icmp type admin-prohibited",
            script,
        )
        self.assertIn(
            "counter name blocked_ipv6 reject with icmpv6 type admin-prohibited",
            script,
        )
        self.assertNotIn("ct state established,related counter accept\n", script)
        with self.assertRaisesRegex(RuntimeError, "run ID"):
            suite.guest_egress_nft_script("not-a-run", ssh)

    def test_guest_egress_structural_digest_excludes_live_counter_values(self):
        document = {
            "nftables": [
                {"metainfo": {"version": "1.0.9"}},
                {
                    "counter": {
                        "family": "inet",
                        "table": "nodrop_bench_offline",
                        "name": "blocked_ipv4",
                        "bytes": 73,
                        "packets": 1,
                    }
                },
                {"rule": {"comment": "reject-other-ipv4", "expr": []}},
            ]
        }
        with mock.patch.object(suite, "_nft_json", return_value=document):
            normalized = suite._nft_stateless_ruleset()
        counter = normalized["nftables"][1]["counter"]
        self.assertNotIn("bytes", counter)
        self.assertNotIn("packets", counter)
        self.assertEqual(document["nftables"][1]["counter"]["packets"], 1)
        changed = json.loads(json.dumps(document))
        changed["nftables"][1]["counter"]["bytes"] = 7300
        changed["nftables"][1]["counter"]["packets"] = 100
        with mock.patch.object(suite, "_nft_json", return_value=changed):
            normalized_changed = suite._nft_stateless_ruleset()
        self.assertEqual(
            suite._canonical_json_sha256(normalized),
            suite._canonical_json_sha256(normalized_changed),
        )

    def test_smoke_records_egress_isolation_as_explicitly_not_required(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(smoke=True)
            runner.out_dir = Path(temp)
            runner.artifacts = []
            with mock.patch.dict(
                os.environ,
                {"NODROP_BPF_EGRESS_ISOLATION_EVIDENCE": ""},
                clear=False,
            ):
                runner._prepare_guest_egress_isolation()
            evidence = json.loads(
                (runner.out_dir / "guest-egress-isolation.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "not-required-smoke")
            self.assertFalse(evidence["required"])
            self.assertEqual(
                runner.egress_isolation_identity,
                suite.guest_egress_fingerprint_identity(evidence),
            )

    def test_start_sysdig_locks_command_and_clears_driver_override_environment(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            runner.sysdig_bin = Path("/opt/pinned/sysdig")
            runner.sysdig_kmod_ko = Path("/opt/pinned/scap.ko")
            cgroups = mock.Mock()
            preexec = lambda: None
            cgroups.preexec.return_value = preexec

            for mode in ("sysdig-kmod", "sysdig-modern-bpf"):
                with self.subTest(mode=mode):
                    case_dir = root / mode
                    case_dir.mkdir()
                    capture = case_dir / "capture.scap"
                    process = mock.Mock()
                    process.poll.return_value = None
                    with mock.patch.dict(
                        os.environ,
                        {
                            "DEBUG": "1",
                            "SYSDIG_BPF_PROBE": "/tmp/legacy-probe.o",
                            "KEEP_ME": "yes",
                        },
                        clear=True,
                    ), mock.patch.object(
                        suite, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")
                    ) as run, mock.patch.object(
                        suite.subprocess, "Popen", return_value=process
                    ) as popen, mock.patch.object(suite.time, "sleep"):
                        self.assertIs(
                            runner._start_sysdig(mode, capture, case_dir, cgroups),
                            process,
                        )

                    command = suite.sysdig_capture_command(
                        runner.sysdig_bin, mode, capture
                    )
                    self.assertEqual(popen.call_args.args[0], command)
                    child_env = popen.call_args.kwargs["env"]
                    self.assertNotIn("DEBUG", child_env)
                    self.assertNotIn("SYSDIG_BPF_PROBE", child_env)
                    self.assertEqual(child_env["KEEP_ME"], "yes")
                    self.assertIs(popen.call_args.kwargs["preexec_fn"], preexec)
                    if mode == "sysdig-kmod":
                        run.assert_called_once_with(
                            ["insmod", runner.sysdig_kmod_ko], timeout=20
                        )
                    else:
                        run.assert_not_called()

    def test_nginx_service_uses_case_owned_prefix_and_temp_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "nginx"
            case_dir.mkdir(parents=True)
            source = root / "bundle" / "nginx-html" / "test.html"
            source.parent.mkdir(parents=True)
            payload = b"pinned nginx document\n"
            source.write_bytes(payload)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nginx_bin = Path("/opt/pinned/nginx")
            runner.nginx_html = source.parent
            runner.nginx_document_sha256 = hashlib.sha256(payload).hexdigest()
            runner.nginx_document_bytes = len(payload)
            runner.nginx_worker = {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": os.getuid(),
                "gid": os.getgid(),
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            }
            runner.out_dir = root
            runner.artifacts = []

            command = runner._nginx_service_command(case_dir)

            prefix = case_dir / "nginx-prefix"
            self.assertEqual(
                command,
                [
                    runner.nginx_bin,
                    "-p",
                    str(prefix) + "/",
                    "-c",
                    case_dir / "nginx.conf",
                    "-g",
                    "daemon off; master_process on;",
                ],
            )
            for relative in (
                "html",
                "logs",
                "client_body_temp",
                "proxy_temp",
                "fastcgi_temp",
                "uwsgi_temp",
                "scgi_temp",
            ):
                path = prefix / relative
                self.assertTrue(path.is_dir())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
            document = prefix / "html" / "test.html"
            self.assertEqual(document.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(document.stat().st_mode), 0o644)
            self.assertEqual(document.stat().st_uid, os.getuid())
            self.assertEqual(document.stat().st_gid, os.getgid())
            config = (case_dir / "nginx.conf").read_text(encoding="utf-8")
            self.assertIn("user benchuser benchgroup;", config)
            self.assertIn(f"root {prefix / 'html'};", config)
            self.assertNotIn(str(runner.nginx_html), config)
            self.assertIn(str(case_dir / "nginx.error.log"), config)
            self.assertIn("worker_connections 1024", config)
            proof = json.loads(
                (case_dir / "nginx.document-root.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(proof["schema"], suite.NGINX_DOCUMENT_PROOF_SCHEMA)
            self.assertEqual(proof["status"], "prepared")
            self.assertEqual(proof["document"]["sha256"], runner.nginx_document_sha256)
            self.assertEqual(proof["document"]["mode"], "0644")
            self.assertEqual(proof["document_root"]["mode"], "0755")
            self.assertEqual(
                {entry["role"] for entry in runner.artifacts},
                {"nginx-document-root", "nginx-config"},
            )

    def test_nginx_worker_identity_is_bound_to_sudo_repo_and_bundle_owner(self):
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        runner.repo = mock.Mock()
        runner.repo.stat.return_value = SimpleNamespace(st_uid=1234, st_gid=2345)
        runner.nginx_html = mock.MagicMock()
        document = mock.Mock()
        runner.nginx_html.__truediv__.return_value = document
        document.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_uid=1234,
            st_gid=2345,
        )
        document.is_symlink.return_value = False
        passwd = SimpleNamespace(pw_name="benchuser", pw_uid=1234, pw_gid=2345)
        group = SimpleNamespace(gr_name="benchgroup", gr_gid=2345)

        with mock.patch.dict(
            os.environ,
            {"SUDO_USER": "benchuser", "SUDO_UID": "1234", "SUDO_GID": "2345"},
            clear=True,
        ), mock.patch.object(
            suite.pwd, "getpwnam", return_value=passwd
        ), mock.patch.object(
            suite.grp, "getgrgid", return_value=group
        ):
            identity = runner._authenticate_nginx_worker()

        self.assertEqual(
            identity,
            {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": 1234,
                "gid": 2345,
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            },
        )

        document.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_uid=9999,
            st_gid=2345,
        )
        with mock.patch.dict(
            os.environ,
            {"SUDO_USER": "benchuser", "SUDO_UID": "1234", "SUDO_GID": "2345"},
            clear=True,
        ), mock.patch.object(
            suite.pwd, "getpwnam", return_value=passwd
        ), mock.patch.object(
            suite.grp, "getgrgid", return_value=group
        ), self.assertRaisesRegex(RuntimeError, "does not own"):
            runner._authenticate_nginx_worker()

    def test_nginx_case_copy_rejects_source_identity_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "nginx"
            case_dir.mkdir(parents=True)
            source = root / "bundle" / "nginx-html" / "test.html"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"changed\n")
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nginx_html = source.parent
            runner.nginx_document_sha256 = "0" * 64
            runner.nginx_document_bytes = source.stat().st_size
            runner.nginx_worker = {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": os.getuid(),
                "gid": os.getgid(),
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            }
            runner.out_dir = root
            runner.artifacts = []

            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                runner._prepare_nginx_document_root(case_dir)

            self.assertFalse((case_dir / "nginx-prefix").exists())

    def test_nginx_http_probe_binds_status_and_body_to_proof_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "nginx"
            case_dir.mkdir(parents=True)
            source = root / "bundle" / "nginx-html" / "test.html"
            source.parent.mkdir(parents=True)
            payload = b"verified nginx body\n"
            source.write_bytes(payload)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nginx_bin = Path("/opt/pinned/nginx")
            runner.nginx_html = source.parent
            runner.nginx_document_sha256 = hashlib.sha256(payload).hexdigest()
            runner.nginx_document_bytes = len(payload)
            runner.nginx_worker = {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": os.getuid(),
                "gid": os.getgid(),
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            }
            runner.out_dir = root
            runner.artifacts = []
            runner._nginx_service_command(case_dir)
            process = mock.Mock()
            process.poll.return_value = None
            response = mock.Mock(status=200)
            response.read.return_value = payload
            connection = mock.Mock()
            connection.getresponse.return_value = response

            with mock.patch.object(
                suite.http.client, "HTTPConnection", return_value=connection
            ):
                runner._probe_nginx_document(process, case_dir, timeout=1.0)

            connection.request.assert_called_once_with(
                "GET",
                "/test.html",
                headers={"Host": "127.0.0.1:8089", "Connection": "close"},
            )
            proof = json.loads(
                (case_dir / "nginx.document-root.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(proof["status"], "verified")
            self.assertEqual(proof["error"], "")
            self.assertEqual(proof["http_probe"]["status_code"], 200)
            self.assertEqual(proof["http_probe"]["body_bytes"], len(payload))
            self.assertEqual(
                proof["http_probe"]["body_sha256"],
                hashlib.sha256(payload).hexdigest(),
            )
            self.assertIn(
                "nginx-document-proof",
                {entry["role"] for entry in runner.artifacts},
            )

    def test_nginx_http_probe_rejects_non_200_and_records_failed_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "nginx"
            case_dir.mkdir(parents=True)
            source = root / "bundle" / "nginx-html" / "test.html"
            source.parent.mkdir(parents=True)
            payload = b"verified nginx body\n"
            source.write_bytes(payload)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nginx_bin = Path("/opt/pinned/nginx")
            runner.nginx_html = source.parent
            runner.nginx_document_sha256 = hashlib.sha256(payload).hexdigest()
            runner.nginx_document_bytes = len(payload)
            runner.nginx_worker = {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": os.getuid(),
                "gid": os.getgid(),
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            }
            runner.out_dir = root
            runner.artifacts = []
            runner._nginx_service_command(case_dir)
            process = mock.Mock()
            process.poll.return_value = None
            response = mock.Mock(status=403)
            response.read.return_value = b"forbidden"
            connection = mock.Mock()
            connection.getresponse.return_value = response

            with mock.patch.object(
                suite.http.client, "HTTPConnection", return_value=connection
            ), self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                runner._probe_nginx_document(process, case_dir, timeout=1.0)

            proof = json.loads(
                (case_dir / "nginx.document-root.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(proof["status"], "failed")
            self.assertIn("HTTP 403", proof["error"])
            self.assertEqual(proof["http_probe"]["status_code"], 403)

    def test_nginx_http_probe_rejects_200_with_wrong_body_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "nginx"
            case_dir.mkdir(parents=True)
            source = root / "bundle" / "nginx-html" / "test.html"
            source.parent.mkdir(parents=True)
            payload = b"verified nginx body\n"
            source.write_bytes(payload)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nginx_bin = Path("/opt/pinned/nginx")
            runner.nginx_html = source.parent
            runner.nginx_document_sha256 = hashlib.sha256(payload).hexdigest()
            runner.nginx_document_bytes = len(payload)
            runner.nginx_worker = {
                "user": "benchuser",
                "group": "benchgroup",
                "uid": os.getuid(),
                "gid": os.getgid(),
                "authentication": (
                    "sudo-caller-matches-repository-and-bundle-owner"
                ),
            }
            runner.out_dir = root
            runner.artifacts = []
            runner._nginx_service_command(case_dir)
            process = mock.Mock()
            process.poll.return_value = None
            response = mock.Mock(status=200)
            response.read.return_value = b"x" * len(payload)
            connection = mock.Mock()
            connection.getresponse.return_value = response

            with mock.patch.object(
                suite.http.client, "HTTPConnection", return_value=connection
            ), self.assertRaisesRegex(RuntimeError, "body identity mismatch"):
                runner._probe_nginx_document(process, case_dir, timeout=1.0)

            proof = json.loads(
                (case_dir / "nginx.document-root.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(proof["status"], "failed")
            self.assertEqual(proof["http_probe"]["status_code"], 200)
            self.assertNotEqual(
                proof["http_probe"]["body_sha256"],
                runner.nginx_document_sha256,
            )

    def test_nginx_workload_probes_document_before_wrk_and_hashes_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "case"
            case_dir.mkdir()
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(
                smoke=True, smoke_workload_sec=1, workload_sec=6
            )
            runner.wrk_bin = Path("/opt/pinned/wrk")
            runner.wrk_latency_script = Path("/opt/pinned/wrk_latency.lua")
            runner.out_dir = root
            runner.artifacts = []
            cgroups = mock.Mock()
            cgroups.preexec.return_value = None
            service = mock.Mock()
            service.poll.return_value = None
            events = []
            output = (
                "Requests/sec: 100000.00\n"
                "nodrop_latency_p50_us=100.000\n"
                "nodrop_latency_p95_us=250.000\n"
                "nodrop_latency_p99_us=500.000\n"
            )

            def probe(*_args, **_kwargs):
                events.append("probe")

            def run(*_args, **_kwargs):
                events.append("wrk")
                return subprocess.CompletedProcess([], 0, output, "")

            with mock.patch.object(
                runner,
                "_nginx_service_command",
                return_value=[Path("/opt/pinned/nginx")],
            ), mock.patch.object(
                suite.subprocess, "Popen", return_value=service
            ), mock.patch.object(
                runner, "_probe_nginx_document", side_effect=probe
            ) as http_probe, mock.patch.object(
                suite, "run_command", side_effect=run
            ), mock.patch.object(
                runner, "_stop_service"
            ) as stop:
                result = runner._run_workload(
                    "nginx_wrk_6s", case_dir, cgroups
                )

            self.assertEqual(events, ["probe", "wrk"])
            http_probe.assert_called_once_with(service, case_dir, timeout=20.0)
            stop.assert_called_once_with(service, case_dir, "nginx")
            self.assertEqual(result.throughput_value, 100000.0)
            self.assertEqual(
                {entry["role"] for entry in runner.artifacts},
                {"nginx-wrk-stdout", "nginx-wrk-stderr"},
            )

    def test_redis_socket_path_is_short_stable_and_case_specific(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / ("very-long-case-component-" * 8)
            first_case = root / "redis-get"
            second_case = root / "redis-set"
            first_case.mkdir(parents=True)
            second_case.mkdir(parents=True)

            first = suite.SysdigComparisonSuite._redis_socket_path(first_case)
            repeated = suite.SysdigComparisonSuite._redis_socket_path(first_case)
            second = suite.SysdigComparisonSuite._redis_socket_path(second_case)

            self.assertEqual(first, repeated)
            self.assertNotEqual(first, second)
            self.assertEqual(first.parent, Path("/tmp"))
            self.assertLess(len(os.fsencode(str(first))), 100)
            self.assertRegex(first.name, r"^nodrop-redis-[0-9a-f]{16}\.sock$")

    def test_redis_unix_table_ignores_same_path_connected_stream_rows(self):
        path = Path("/tmp/redis.sock")
        table = (
            "Num RefCount Protocol Flags Type St Inode Path\n"
            "0000: 00000002 00000000 00010000 0001 01 7654 /tmp/redis.sock\n"
            "0000: 00000003 00000000 00000000 0001 03 7655 /tmp/redis.sock\n"
        )

        identity = suite._redis_unix_listener_identity(table, path)

        self.assertEqual(identity["socket_inode"], 7654)
        self.assertEqual(identity["socket_flags"], "00010000")
        self.assertEqual(identity["socket_type"], "0001")
        self.assertEqual(identity["socket_state"], "01")
        self.assertTrue(identity["socket_listener"])

    def test_redis_unix_table_rejects_two_listener_rows(self):
        table = (
            "Num RefCount Protocol Flags Type St Inode Path\n"
            "0000: 00000002 00000000 00010000 0001 01 7654 /tmp/redis.sock\n"
            "0000: 00000002 00000000 00010000 0001 01 7656 /tmp/redis.sock\n"
        )

        with self.assertRaisesRegex(RuntimeError, "multiple listener"):
            suite._redis_unix_listener_identity(
                table, Path("/tmp/redis.sock")
            )

    def test_redis_unix_table_rejects_missing_listener(self):
        table = (
            "Num RefCount Protocol Flags Type St Inode Path\n"
            "0000: 00000003 00000000 00000000 0001 03 7655 /tmp/redis.sock\n"
        )

        with self.assertRaisesRegex(RuntimeError, "listener is missing"):
            suite._redis_unix_listener_identity(
                table, Path("/tmp/redis.sock")
            )

    def test_redis_unix_table_rejects_zero_listener_inode(self):
        table = (
            "Num RefCount Protocol Flags Type St Inode Path\n"
            "0000: 00000002 00000000 00010000 0001 01 0 /tmp/redis.sock\n"
        )

        with self.assertRaisesRegex(RuntimeError, "listener inode is invalid"):
            suite._redis_unix_listener_identity(
                table, Path("/tmp/redis.sock")
            )

    def test_redis_proof_binds_tgid_cgroup_and_root_0700_socket(self):
        with tempfile.TemporaryDirectory() as temp:
            redis_socket = Path(temp) / "redis.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(redis_socket))
            listener.listen(1)
            os.chmod(redis_socket, 0o700)
            try:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                runner.redis_server = Path("/proc/self/exe").resolve()
                binary_stat = runner.redis_server.stat()
                process = mock.Mock(pid=os.getpid())
                process.poll.return_value = None
                cgroup_line = Path("/proc/self/cgroup").read_text(
                    encoding="utf-8"
                ).splitlines()[0]
                identity = {
                    "start_ticks": 12345,
                    "comm": suite.REDIS_COMM,
                    "exe": str(runner.redis_server),
                    "exe_dev": binary_stat.st_dev,
                    "exe_ino": binary_stat.st_ino,
                }
                with mock.patch.object(
                    runner, "_read_task_identity", return_value=identity
                ):
                    proof = runner._read_redis_service_proof(
                        process,
                        redis_socket,
                        expected_cgroup=cgroup_line,
                    )

                self.assertEqual(proof["pid"], os.getpid())
                self.assertEqual(proof["tgid"], os.getpid())
                self.assertEqual(proof["cgroup"], cgroup_line)
                self.assertTrue(proof["cgroup_verified"])
                self.assertEqual(proof["path_uid"], 0)
                self.assertEqual(proof["path_gid"], 0)
                self.assertEqual(proof["path_permissions"], 0o700)
                self.assertEqual(proof["socket_type"], "0001")
                self.assertEqual(proof["socket_state"], "01")
                self.assertEqual(proof["socket_flags"], "00010000")
                self.assertTrue(proof["socket_listener"])

                os.chmod(redis_socket, 0o770)
                with mock.patch.object(
                    runner, "_read_task_identity", return_value=identity
                ), self.assertRaisesRegex(RuntimeError, "exactly 0700"):
                    runner._read_redis_service_proof(
                        process,
                        redis_socket,
                        expected_cgroup=cgroup_line,
                    )
                with mock.patch.object(
                    runner, "_read_task_identity", return_value=identity
                ), self.assertRaisesRegex(RuntimeError, "exact workload cgroup"):
                    os.chmod(redis_socket, 0o700)
                    runner._read_redis_service_proof(
                        process,
                        redis_socket,
                        expected_cgroup="0::/wrong",
                    )
            finally:
                listener.close()

    def test_redis_proof_rejects_multiple_leader_fds_for_listener(self):
        with tempfile.TemporaryDirectory() as temp:
            redis_socket = Path(temp) / "redis.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(redis_socket))
            listener.listen(1)
            duplicate_fd = os.dup(listener.fileno())
            os.chmod(redis_socket, 0o700)
            try:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                runner.redis_server = Path("/proc/self/exe").resolve()
                binary_stat = runner.redis_server.stat()
                process = mock.Mock(pid=os.getpid())
                process.poll.return_value = None
                cgroup_line = Path("/proc/self/cgroup").read_text(
                    encoding="utf-8"
                ).splitlines()[0]
                identity = {
                    "start_ticks": 12345,
                    "comm": suite.REDIS_COMM,
                    "exe": str(runner.redis_server),
                    "exe_dev": binary_stat.st_dev,
                    "exe_ino": binary_stat.st_ino,
                }
                with mock.patch.object(
                    runner, "_read_task_identity", return_value=identity
                ), self.assertRaisesRegex(RuntimeError, "exactly one"):
                    runner._read_redis_service_proof(
                        process,
                        redis_socket,
                        expected_cgroup=cgroup_line,
                    )
            finally:
                os.close(duplicate_fd)
                listener.close()

    def test_redis_cleanup_preserves_first_rejected_stop_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            process = mock.Mock(pid=7001)
            process.poll.return_value = None
            redis_socket = case_dir / "redis.sock"
            ready = {
                "schema": "nodrop.benchmark.redis-service-proof/v1",
                "pid": 7001,
                "tgid": 7001,
                "start_ticks": 12345,
                "comm": suite.REDIS_COMM,
                "exe_dev": 2049,
                "exe_ino": 991,
                "path": str(redis_socket),
                "path_dev": 2049,
                "path_ino": 992,
                "path_uid": 0,
                "path_gid": 0,
                "path_permissions": 0o700,
                "cgroup": "unavailable-smoke",
                "cgroup_verified": False,
                "socket_inode": 7654,
                "socket_flags": "00010000",
                "socket_type": "0001",
                "socket_state": "01",
                "socket_listener": True,
                "leader_fd": 8,
            }
            service = suite.RedisService(process, redis_socket, ready)
            with mock.patch.object(
                runner,
                "_read_redis_service_proof",
                side_effect=[RuntimeError("listener ambiguous"), dict(ready)],
            ), mock.patch.object(runner, "_stop_service") as stop, mock.patch.object(
                runner, "_process_identity", return_value=None
            ), mock.patch.object(suite.os.path, "lexists", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "listener ambiguous"):
                    runner._stop_redis_service(service, case_dir)

                first = json.loads(
                    (case_dir / "redis.service.stop.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(first["status"], "rejected")
                self.assertEqual(first["error"], "listener ambiguous")

                runner._stop_redis_service(service, case_dir)

            preserved = json.loads(
                (case_dir / "redis.service.stop.json").read_text(
                    encoding="utf-8"
                )
            )
            retry_path = case_dir / "redis.service.stop.attempt-2.json"
            retry = json.loads(retry_path.read_text(encoding="utf-8"))
            self.assertEqual(preserved["status"], "rejected")
            self.assertEqual(preserved["error"], "listener ambiguous")
            self.assertEqual(retry["status"], "stopped")
            self.assertEqual(retry["attempt"], 2)
            self.assertEqual(
                retry["canonical_proof_preserved"],
                "redis.service.stop.json",
            )
            stop.assert_called_once_with(process, case_dir, suite.REDIS_COMM)

    def test_redis_business_command_uses_prepared_service_without_lifecycle_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.redis_benchmark = Path("/opt/pinned/redis-benchmark")
            runner.args = SimpleNamespace(smoke=True)
            process = mock.Mock(pid=7001)
            process.poll.return_value = None
            redis_socket = Path("/tmp/nodrop-redis-unit.sock")
            service = suite.RedisService(process, redis_socket, {})
            cgroups = mock.Mock()
            cgroups.enabled = False
            cgroups.preexec.return_value = None
            output = (
                "====== GET ======\n"
                "50.00% <= 0.500 milliseconds\n"
                "95.00% <= 0.700 milliseconds\n"
                "99.00% <= 0.900 milliseconds\n"
                "100000.00 requests per second\n"
            )
            with mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ) as run, mock.patch.object(
                suite.subprocess, "Popen"
            ) as popen, mock.patch.object(
                runner, "_stop_service"
            ) as stop:
                result = runner._run_workload(
                    "redis_get_300k",
                    case_dir,
                    cgroups,
                    redis_service=service,
                )

            self.assertEqual(result.throughput_value, 100000.0)
            command = run.call_args.args[0]
            self.assertEqual(command[0], runner.redis_benchmark)
            self.assertEqual(command[command.index("-s") + 1], redis_socket)
            popen.assert_not_called()
            stop.assert_not_called()
            cgroups.metrics.assert_not_called()

    def test_non_redis_workload_does_not_observe_redis_service(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.pwrite_bench = Path("/opt/pinned/nodrop_pwrite_bench")
            runner.args = SimpleNamespace(smoke=True, smoke_workload_sec=1)
            cgroups = mock.Mock()
            cgroups.preexec.return_value = None
            unrelated = mock.Mock()
            output = (
                "producer_loops=100\n"
                "producer_pwrite_calls=100\n"
                "producer_read_calls=0\n"
                "producer_elapsed_ns=1000000\n"
                "producer_workers=4\n"
                "producer_workers_completed=4\n"
                "producer_failures=0\n"
            )
            with mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ):
                result = runner._run_workload(
                    "io_pwrite_6s",
                    case_dir,
                    cgroups,
                    redis_service=unrelated,
                )

            self.assertEqual(result.throughput_metric, "io_ops_per_sec")
            self.assertEqual(unrelated.mock_calls, [])

    def test_redis_lifecycle_wraps_capture_in_every_mode(self):
        source = (TEST_DIR / "sysdig_comparison_suite.py").read_text(
            encoding="utf-8"
        )
        start = source.index("    def execute_case(")
        end = source.index("    def _schedule(", start)
        execute = source[start:end]
        redis_ready = execute.index("self._start_redis_service(")
        redis_quiet = execute.index(
            "self._redis_pre_capture_filesystem_settle("
        )
        nodrop_start = execute.index("self._start_nodrop(")
        sysdig_start = execute.index("self._start_sysdig(")
        business = execute.index("result = self._run_workload(")
        redis_stop = execute.index("self._stop_redis_service(", business)
        nodrop_stop = execute.index("receipt, stats = self._stop_nodrop(")
        sysdig_stop = execute.index("out, err = self._stop_process(")

        self.assertLess(redis_ready, nodrop_start)
        self.assertLess(redis_ready, sysdig_start)
        self.assertLess(redis_ready, redis_quiet)
        self.assertLess(redis_quiet, nodrop_start)
        self.assertLess(redis_quiet, sysdig_start)
        self.assertLess(nodrop_start, business)
        self.assertLess(sysdig_start, business)
        self.assertLess(business, redis_stop)
        self.assertLess(redis_stop, nodrop_stop)
        self.assertLess(redis_stop, sysdig_stop)
        self.assertIn('"redis_service_order": [', source)
        self.assertIn('"server-ready-and-authenticated"', source)
        self.assertIn('"server-exact-stop-and-socket-removal"', source)
        self.assertIn('"business-command-pre-post-delta"', source)
        self.assertIn('"post-business-absolute"', source)
        self.assertIn("result.business_cgroup_metrics", execute)
        run_workload_start = source.index("    def _run_workload(")
        run_workload_end = source.index(
            "    def _collect_nodrop_files(", run_workload_start
        )
        run_workload = source[run_workload_start:run_workload_end]
        self.assertIn(
            'workload.startswith("redis_") and cgroups.enabled',
            run_workload,
        )
        self.assertNotIn(
            'workload.startswith("redis_") and not self.args.smoke',
            run_workload,
        )

    def test_redis_formal_cgroup_row_uses_business_delta_and_post_peak(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "case"
            case_dir.mkdir()
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.out_dir = root
            runner.artifacts = []
            runner.redis_benchmark = Path("/opt/pinned/redis-benchmark")
            runner.args = SimpleNamespace(smoke=False)
            process = mock.Mock(pid=7001)
            process.poll.return_value = None
            service = suite.RedisService(
                process, Path("/tmp/nodrop-redis-formal.sock"), {}
            )
            before = {
                "cpu_usec": 100,
                "user_usec": 60,
                "system_usec": 40,
                "memory_peak_bytes": 1024,
                "io_rbytes": 10,
                "io_wbytes": 20,
                "io_rios": 1,
                "io_wios": 2,
            }
            after = {
                "cpu_usec": 175,
                "user_usec": 105,
                "system_usec": 70,
                "memory_peak_bytes": 4096,
                "io_rbytes": 110,
                "io_wbytes": 220,
                "io_rios": 11,
                "io_wios": 22,
            }
            cgroups = mock.Mock(enabled=True)
            cgroups.preexec.return_value = None
            cgroups.metrics.side_effect = [before, after]
            output = (
                "====== GET ======\n"
                "50.00% <= 0.500 milliseconds\n"
                "95.00% <= 0.700 milliseconds\n"
                "99.00% <= 0.900 milliseconds\n"
                "100000.00 requests per second\n"
            )
            with mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ):
                result = runner._run_workload(
                    "redis_get_300k",
                    case_dir,
                    cgroups,
                    redis_service=service,
                )

            self.assertEqual(
                result.business_cgroup_metrics,
                {
                    "cpu_usec": 75,
                    "user_usec": 45,
                    "system_usec": 30,
                    "memory_peak_bytes": 4096,
                    "io_rbytes": 100,
                    "io_wbytes": 200,
                    "io_rios": 10,
                    "io_wios": 20,
                },
            )
            cgroups.metrics.assert_has_calls(
                [
                    mock.call("workload", strict=True),
                    mock.call("workload", strict=True),
                ]
            )
            evidence = json.loads(
                (case_dir / "redis.business-cgroup.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                evidence["cpu_io_semantics"], "pre-post-delta"
            )
            self.assertEqual(
                evidence["memory_peak_semantics"],
                "post-business-absolute",
            )

    def test_cgroup_projection_requires_the_normalized_cpu_key(self):
        metrics = {
            "cpu_usec": 30,
            "user_usec": 20,
            "system_usec": 10,
            "memory_peak_bytes": 4096,
            "io_rbytes": 1,
            "io_wbytes": 2,
            "io_rios": 3,
            "io_wios": 4,
        }
        self.assertEqual(
            suite.SysdigComparisonSuite._metric_prefix("workload", metrics),
            {
                "workload_cpu_usec": 30,
                "workload_user_usec": 20,
                "workload_system_usec": 10,
                "workload_memory_peak_bytes": 4096,
                "workload_io_rbytes": 1,
                "workload_io_wbytes": 2,
                "workload_io_rios": 3,
                "workload_io_wios": 4,
            },
        )
        raw_kernel_metrics = dict(metrics)
        raw_kernel_metrics["usage_usec"] = raw_kernel_metrics.pop("cpu_usec")
        with self.assertRaisesRegex(
            RuntimeError, "missing normalized fields: cpu_usec"
        ):
            suite.SysdigComparisonSuite._metric_prefix(
                "workload", raw_kernel_metrics
            )

        with self.assertRaisesRegex(
            RuntimeError, "Redis business cgroup evidence is missing cpu_usec"
        ):
            suite.SysdigComparisonSuite._business_cgroup_delta(
                raw_kernel_metrics, raw_kernel_metrics
            )

    def test_redis_exact_shutdown_rejects_identity_or_socket_drift(self):
        ready = {
            "schema": "nodrop.benchmark.redis-service-proof/v1",
            "pid": 7001,
            "start_ticks": 12345,
            "comm": suite.REDIS_COMM,
            "exe_dev": 2049,
            "exe_ino": 991,
            "path": "/tmp/nodrop-redis-proof.sock",
            "path_dev": 2049,
            "path_ino": 992,
            "path_uid": 0,
            "socket_inode": 7654,
            "socket_type": "0001",
            "leader_fd": 8,
        }
        changes = (
            ("leader identity", "start_ticks", 12346),
            ("socket identity", "socket_inode", 7655),
        )
        for label, field, value in changes:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                process = mock.Mock(pid=7001)
                process.poll.return_value = None
                service = suite.RedisService(
                    process, Path(ready["path"]), ready
                )
                current = dict(ready)
                current[field] = value
                with mock.patch.object(
                    runner,
                    "_read_redis_service_proof",
                    return_value=current,
                ), mock.patch.object(
                    runner, "_stop_service"
                ) as stop, self.assertRaisesRegex(
                    RuntimeError, field
                ):
                    runner._stop_redis_service(service, Path(temp))

                stop.assert_not_called()
                evidence = json.loads(
                    (Path(temp) / "redis.service.stop.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(evidence["status"], "rejected")

    def test_redis_exact_shutdown_requires_leader_and_socket_disappearance(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            process = mock.Mock(pid=7001)
            process.poll.return_value = None
            redis_socket = case_dir / "redis.sock"
            ready = {
                "schema": "nodrop.benchmark.redis-service-proof/v1",
                "pid": 7001,
                "start_ticks": 12345,
                "comm": suite.REDIS_COMM,
                "exe_dev": 2049,
                "exe_ino": 991,
                "path": str(redis_socket),
                "path_dev": 2049,
                "path_ino": 992,
                "path_uid": 0,
                "socket_inode": 7654,
                "socket_type": "0001",
                "leader_fd": 8,
            }
            service = suite.RedisService(process, redis_socket, ready)
            with mock.patch.object(
                runner, "_read_redis_service_proof", return_value=dict(ready)
            ), mock.patch.object(
                runner, "_stop_service"
            ) as stop, mock.patch.object(
                runner, "_process_identity", return_value=None
            ), mock.patch.object(
                suite.os.path, "lexists", return_value=False
            ):
                runner._stop_redis_service(service, case_dir)

            stop.assert_called_once_with(process, case_dir, suite.REDIS_COMM)
            evidence = json.loads(
                (case_dir / "redis.service.stop.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "stopped")
            self.assertTrue(evidence["leader_gone"])
            self.assertTrue(evidence["socket_gone"])

    def test_wrk_latency_parser_records_interpolated_p95(self):
        result = suite.parse_wrk_output(
            """
Requests/sec: 125000.50
Latency Distribution
  50%  1.00ms
  75%  1.50ms
  90%  2.00ms
  99%  3.80ms
"""
        )
        self.assertEqual(result.throughput_metric, "requests_per_sec")
        self.assertEqual(result.throughput_value, 125000.50)
        self.assertEqual(result.latency_p50_us, 1000.0)
        self.assertEqual(result.latency_p95_us, 3000.0)
        self.assertEqual(result.latency_p99_us, 3800.0)
        self.assertEqual(result.latency_method, "wrk-linear-interpolation-p90-p99")

    def test_wrk_lua_histogram_provides_exact_p95(self):
        result = suite.parse_wrk_output(
            """
Requests/sec: 100000.00
nodrop_latency_p50_us=100.000
nodrop_latency_p95_us=250.000
nodrop_latency_p99_us=500.000
"""
        )
        self.assertEqual(result.latency_method, "wrk-histogram-lua")
        self.assertEqual(result.latency_p50_us, 100.0)
        self.assertEqual(result.latency_p95_us, 250.0)
        self.assertEqual(result.latency_p99_us, 500.0)

    def test_wrk_parser_accepts_explicit_zero_http_and_socket_errors(self):
        result = suite.parse_wrk_output(
            """
Non-2xx or 3xx responses: 0
Socket errors: connect 0, read 0, write 0, timeout 0
Requests/sec: 100000.00
nodrop_latency_p50_us=100.000
nodrop_latency_p95_us=250.000
nodrop_latency_p99_us=500.000
"""
        )
        self.assertEqual(result.throughput_value, 100000.0)

    def test_wrk_parser_rejects_nonzero_duplicate_and_malformed_http_errors(self):
        suffix = (
            "Requests/sec: 100000.00\n"
            "nodrop_latency_p50_us=100.000\n"
            "nodrop_latency_p95_us=250.000\n"
            "nodrop_latency_p99_us=500.000\n"
        )
        cases = (
            (
                "Non-2xx or 3xx responses: 42\n" + suffix,
                "reported non-2xx/3xx responses: 42",
            ),
            (
                "Non-2xx or 3xx responses: 0\n"
                "Non-2xx or 3xx responses: 0\n"
                + suffix,
                "duplicate non-2xx/3xx response",
            ),
            (
                "Non-2xx or 3xx responses: unknown\n" + suffix,
                "malformed non-2xx/3xx response",
            ),
        )
        for output, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(
                RuntimeError, error
            ):
                suite.parse_wrk_output(output)

    def test_wrk_parser_rejects_nonzero_duplicate_and_malformed_socket_errors(self):
        suffix = (
            "Requests/sec: 100000.00\n"
            "nodrop_latency_p50_us=100.000\n"
            "nodrop_latency_p95_us=250.000\n"
            "nodrop_latency_p99_us=500.000\n"
        )
        cases = (
            (
                "Socket errors: connect 0, read 1, write 0, timeout 2\n" + suffix,
                "reported socket errors",
            ),
            (
                "Socket errors: connect 0, read 0, write 0, timeout 0\n"
                "Socket errors: connect 0, read 0, write 0, timeout 0\n"
                + suffix,
                "duplicate socket error",
            ),
            (
                "Socket errors: connect none, read 0, write 0, timeout 0\n"
                + suffix,
                "malformed socket error",
            ),
        )
        for output, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(
                RuntimeError, error
            ):
                suite.parse_wrk_output(output)

    def test_redis_get_and_set_remain_separate(self):
        output = (
            "====== GET ======\n"
            "49.00% <= 0.400 milliseconds\n"
            "50.00% <= 0.500 milliseconds\n"
            "95.00% <= 0.700 milliseconds\n"
            "99.00% <= 0.900 milliseconds\n"
            "100000.00 requests per second\n"
        )
        get = suite.parse_redis_output(output, "GET")
        self.assertEqual(get.throughput_value, 100000.0)
        self.assertEqual(get.latency_p95_us, 700.0)
        self.assertEqual(get.latency_p99_us, 900.0)
        with self.assertRaisesRegex(RuntimeError, "SET"):
            suite.parse_redis_output(output, "SET")

    def test_sysdig_stats_accept_current_and_legacy_labels(self):
        current = suite.parse_sysdig_stats("Events captured: 99\nEvents dropped: 1\n")
        self.assertEqual(
            current,
            {
                "driver_events": None,
                "captured_events": 99,
                "driver_drops": 1,
            },
        )
        legacy = suite.parse_sysdig_stats(
            "Driver Events: 100\nCaptured Events: 98\nDriver Drops: 2\n"
        )
        self.assertEqual(
            legacy,
            {
                "driver_events": 100,
                "captured_events": 98,
                "driver_drops": 2,
            },
        )

    def test_sysdig_native_counters_do_not_create_a_success_ratio(self):
        fields = suite.sysdig_capture_row_fields(
            {
                "driver_events": 100,
                "captured_events": 98,
                "driver_drops": 7,
            }
        )
        self.assertEqual(fields["capture_seen"], 100)
        self.assertEqual(fields["capture_success"], 98)
        self.assertEqual(fields["capture_drops"], 7)
        self.assertEqual(fields["capture_success_ratio"], "")

        without_driver_total = suite.sysdig_capture_row_fields(
            {
                "driver_events": None,
                "captured_events": 98,
                "driver_drops": 7,
            }
        )
        self.assertEqual(without_driver_total["capture_seen"], "")
        self.assertEqual(without_driver_total["capture_success_ratio"], "")

    def test_sysdig_stats_fail_closed_when_drop_evidence_is_missing(self):
        with self.assertRaisesRegex(RuntimeError, "dropped events"):
            suite.parse_sysdig_stats("Events captured: 99\n")

    def test_unified_build_dir_controls_all_built_artifact_defaults(self):
        build_dir = "/tmp/nodrop-build-vm"
        with mock.patch.object(
            sys,
            "argv",
            [
                "unified_capture_bench.py",
                "--suite",
                "sysdig-comparison",
                "--build-dir",
                build_dir,
            ],
        ):
            args = parse_unified_args()
        self.assertEqual(args.nodrop_ebpf_bin, f"{build_dir}/nodrop")
        self.assertEqual(args.nodrop_bpf_ctl, f"{build_dir}/nodrop_bpf_ctl")
        self.assertEqual(args.nodrop_bpf_ko, f"{build_dir}/nodrop_bpf.ko")
        self.assertEqual(
            args.pwrite_bench_bin,
            f"{build_dir}/scripts/tests/nodrop_pwrite_bench",
        )
        self.assertEqual(
            args.common_event_oracle_bin,
            f"{build_dir}/scripts/tests/nodrop_common_event_oracle",
        )

    def test_unified_smoke_accepts_focused_sysdig_subset(self):
        with mock.patch.object(
            sys,
            "argv",
            [
                "unified_capture_bench.py",
                "--suite",
                "sysdig-comparison",
                "--smoke",
                "--repeats",
                "1",
                "--modes",
                "sysdig-kmod",
                "--workloads",
                "io_pwrite_6s",
            ],
        ):
            args = parse_unified_args()
        runner = suite.SysdigComparisonSuite(args)
        self.assertEqual(runner.modes, ["sysdig-kmod"])
        self.assertEqual(runner.workloads, ["io_pwrite_6s"])
        self.assertTrue(runner.noise.required)
        self.assertEqual(
            runner.noise.quiesce_service_units,
            ["rsyslog.service", "systemd-timesyncd.service"],
        )
        self.assertEqual(
            runner.noise.quiesce_service_units,
            sorted(set(runner.noise.quiesce_service_units)),
        )
        self.assertEqual(
            runner.noise.deferred_vm_name, "nodrop-compare-68"
        )
        self.assertEqual(
            list(runner._schedule()),
            [
                ("warmup", 0, "io_pwrite_6s", ["sysdig-kmod"]),
                ("measured", 1, "io_pwrite_6s", ["sysdig-kmod"]),
            ],
        )
        runner._validate_contract()

    def test_unified_formal_rejects_any_sysdig_subset_override(self):
        overrides = (
            ("--modes", "sysdig-kmod"),
            ("--workloads", "io_pwrite_6s"),
            (
                "--modes",
                "baseline,nodrop-global,sysdig-kmod,sysdig-modern-bpf",
            ),
        )
        for option, value in overrides:
            with self.subTest(option=option, value=value), mock.patch.object(
                sys,
                "argv",
                [
                    "unified_capture_bench.py",
                    "--suite",
                    "sysdig-comparison",
                    option,
                    value,
                ],
            ), mock.patch("sys.stderr", new=io.StringIO()), self.assertRaises(
                SystemExit
            ) as raised:
                parse_unified_args()
            self.assertEqual(raised.exception.code, 2)

    def test_completion_receipt_is_final_and_run_bound(self):
        run_id = f"{os.getpid():032x}"
        root = Path("/tmp/nodrop_bpf")
        root.mkdir(parents=True, exist_ok=True)
        receipt = root / f"collector-{run_id}.completion.env"
        receipt.write_text(
            "schema=nodrop.collector.completion/v1\n"
            f"run_id={run_id}\n"
            "status=success\n"
            "ebpf_seen=10\n"
            "ebpf_emitted=10\n"
            "ebpf_dropped=0\n"
            "ebpf_skipped=0\n"
            "ebpf_filtered=0\n"
            "ebpf_attach_fail=0\n"
            "threadlet_seen=10\n"
            "threadlet_emitted=10\n"
            "threadlet_dropped=0\n"
            "threadlet_skipped=0\n"
            "threadlet_filtered=0\n"
            "threadlet_flush_stop=1\n"
            "threadlet_active_threads=0\n"
            "threadlet_invariant_violation=0\n"
            "enabled=0\n"
            "runtime_state=0\n"
            "nodrop_bpf_gate=0\n"
            "active_threads=0\n",
            encoding="utf-8",
        )
        try:
            parsed = suite.parse_completion_receipt(receipt, run_id)
            self.assertEqual(parsed["ebpf_seen"], 10)
            self.assertEqual(parsed["threadlet_emitted"], 10)
            with self.assertRaisesRegex(RuntimeError, "run ID"):
                suite.parse_completion_receipt(receipt, "not-a-run-id")
        finally:
            receipt.unlink(missing_ok=True)

    def test_workload_services_are_owned_and_foreground(self):
        source = (TEST_DIR / "sysdig_comparison_suite.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('run_command(["pkill", "-x", "redis-server"]', source)
        self.assertIn('"daemon off; master_process on;"', source)
        self.assertIn('"--daemonize",', source)
        self.assertIn('case_dir / "redis.service.ready.json"', source)
        self.assertIn('case_dir / "redis.service.stop.json"', source)
        self.assertIn('"evt.type=pwrite and evt.dir=<"', source)
        self.assertIn('"--uid",\n            "all"', source)
        self.assertIn('"--data-snaplen",\n            SNAPLEN', source)
        self.assertIn(
            'case_dir / "collector.stdout.log"\n            ).is_file()',
            source,
        )


class CommonEventOracleTests(unittest.TestCase):
    MARKER = "NODROP_ORACLE_00000001_00000002_0000_00000003___"

    def expected_record(self):
        return {
            "tgid": 1,
            "tid": 2,
            "syscall": "pwrite",
            "fd": 4,
            "size": 48,
            "offset": 192,
            "marker": self.MARKER,
        }

    def test_key_does_not_include_tgid(self):
        first = self.expected_record()
        second = dict(first, tgid=9999)
        self.assertEqual(suite.oracle_key(first), suite.oracle_key(second))

    def test_nodrop_and_sysdig_parse_to_same_key(self):
        expected = self.expected_record()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thread.buf"
            path.write_text(
                f"123 2 (1): pwrite(fd=4, size=48, pos=192, res=48, data={self.MARKER})\n",
                encoding="utf-8",
            )
            nodrop = suite.parse_nodrop_oracle_lines([path])
        sysdig = suite.parse_sysdig_oracle_lines(
            f"2\tpwrite64\t4\t48\t192\t{self.MARKER}\n"
        )
        self.assertEqual(suite.oracle_key(expected), suite.oracle_key(nodrop[0]))
        self.assertEqual(suite.oracle_key(expected), suite.oracle_key(sysdig[0]))

    def test_pinned_sysdig_resolved_fd_fixture_requires_rawarg_fd(self):
        # Pinned Sysdig 0.41.4 produced these two representations for the same
        # pwrite event: evt.arg.fd resolves to a typed path, while
        # evt.rawarg.fd preserves the numeric descriptor required by the key.
        resolved = (
            "3561\tpwrite\t<f>/home/kmoddebug/nodrop_bpf/lab-results/"
            "bench/io-work/pwrite-2.bin\t48\t192\t"
            f"{self.MARKER}\n"
        )
        raw = f"3561\tpwrite\t6\t48\t192\t{self.MARKER}\n"
        with self.assertRaisesRegex(RuntimeError, "Sysdig oracle number"):
            suite.parse_sysdig_oracle_lines(resolved)
        parsed = suite.parse_sysdig_oracle_lines(raw)
        self.assertEqual(parsed[0]["fd"], 6)
        self.assertEqual(
            suite.oracle_key(parsed[0]),
            (3561, "pwrite", 6, 48, 192, self.MARKER),
        )

    def test_oracle_offline_command_requests_raw_fd(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            runner.sysdig_bin = Path("/opt/pinned/sysdig")
            capture = case_dir / "capture.scap"
            output = f"2\tpwrite64\t4\t48\t192\t{self.MARKER}\n"
            with mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ) as run:
                parsed = runner._parse_sysdig_oracle_capture(capture, case_dir)
            command = run.call_args.args[0]
            self.assertIn("%evt.rawarg.fd", command[4])
            self.assertNotIn("%evt.arg.fd", command[4])
            self.assertEqual(parsed[0]["fd"], 4)

    def test_compare_reports_duplicate_missing_and_unexpected(self):
        expected = [self.expected_record(), dict(self.expected_record(), offset=256)]
        observed = [self.expected_record(), self.expected_record(), dict(self.expected_record(), offset=320)]
        result = suite.compare_oracle(expected, observed)
        self.assertEqual(result["expected"], 2)
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["duplicates"], 1)
        self.assertEqual(result["missing"], 1)
        self.assertEqual(result["unexpected"], 1)
        self.assertEqual(result["success_ratio"], 0.5)

    def test_expected_jsonl_rejects_partial_and_duplicate_lines(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "expected.jsonl"
            payload = json.dumps(self.expected_record(), separators=(",", ":"))
            path.write_text(payload, encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "partial"):
                suite.read_expected_oracle(path)
            path.write_text(payload + "\n" + payload + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "duplicate"):
                suite.read_expected_oracle(path)

    def test_c_workload_emits_fixed_budget_and_unique_keys(self):
        source = TEST_DIR / "nodrop_common_event_oracle.c"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "oracle"
            subprocess.run(
                ["cc", "-Wall", "-Wextra", "-Werror", "-pthread", source, "-o", binary],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            expected = root / "expected.jsonl"
            data = root / "data.bin"
            proc = subprocess.run(
                [
                    binary,
                    "--threads",
                    "2",
                    "--events-per-thread",
                    "10",
                    "--expected",
                    expected,
                    "--data-file",
                    data,
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertIn("oracle_expected=20", proc.stdout)
            records = suite.read_expected_oracle(expected)
            self.assertEqual(len(records), 20)
            self.assertEqual(len({suite.oracle_key(record) for record in records}), 20)
            self.assertEqual(data.stat().st_size, ((2 * 10 - 1) * 64) + 48)

    def test_pwrite_workload_has_no_read_side(self):
        source = TEST_DIR / "nodrop_pwrite_bench.c"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "pwrite-bench"
            subprocess.run(
                ["cc", "-Wall", "-Wextra", "-Werror", "-pthread", source, "-o", binary],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            proc = subprocess.run(
                [binary, "1", "2", "4096", "1", root / "work"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            values = suite.parse_key_values(proc.stdout)
            self.assertEqual(values["producer_workers"], "2")
            self.assertEqual(values["producer_workers_completed"], "2")
            self.assertEqual(values["producer_failures"], "0")
            self.assertEqual(values["producer_read_calls"], "0")
            self.assertEqual(values["producer_pwrite_calls"], values["producer_loops"])
            self.assertGreater(int(values["producer_loops"]), 0)


class SysdigCollectorStopEvidenceTests(unittest.TestCase):
    def test_sigint_timeout_preserves_output_collected_after_kill(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            proc = mock.Mock()
            proc.poll.return_value = None
            proc.communicate.side_effect = [
                subprocess.TimeoutExpired(
                    ["sysdig"], 0.01, output="partial stdout\n", stderr="partial stderr\n"
                ),
                ("final stdout\n", "final stderr\n"),
            ]

            with self.assertRaisesRegex(
                RuntimeError, "collector did not stop after SIGINT"
            ):
                suite.SysdigComparisonSuite._stop_process(
                    proc, case_dir, timeout=0.01
                )

            proc.send_signal.assert_called_once_with(signal.SIGINT)
            proc.kill.assert_called_once_with()
            self.assertEqual(
                (case_dir / "collector.stdout.log").read_text(encoding="utf-8"),
                "final stdout\n",
            )
            self.assertEqual(
                (case_dir / "collector.stderr.log").read_text(encoding="utf-8"),
                "final stderr\n",
            )

    def test_second_communicate_exception_preserves_its_partial_output(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            proc = mock.Mock()
            proc.poll.return_value = None
            proc.communicate.side_effect = [
                subprocess.TimeoutExpired(
                    ["sysdig"], 0.01, output=b"before kill\n", stderr=None
                ),
                subprocess.TimeoutExpired(
                    ["sysdig"], 0.01, output=b"after kill\n", stderr=b"still running\n"
                ),
            ]

            with self.assertRaisesRegex(RuntimeError, "output collection failed"):
                suite.SysdigComparisonSuite._stop_process(
                    proc, case_dir, timeout=0.01
                )

            self.assertEqual(
                (case_dir / "collector.stdout.log").read_text(encoding="utf-8"),
                "after kill\n",
            )
            self.assertEqual(
                (case_dir / "collector.stderr.log").read_text(encoding="utf-8"),
                "still running\n",
            )


class CaptureLifecycleSafetyTests(unittest.TestCase):
    @staticmethod
    def _hex_u32(value: int, *, prefix: bool = True):
        values = [f"{byte:02x}" for byte in value.to_bytes(4, "little")]
        return [f"0x{value}" for value in values] if prefix else values

    @classmethod
    def _prog_array_dump(cls, program_ids):
        return [
            {
                "key": cls._hex_u32(key),
                "value": cls._hex_u32(program_id),
            }
            for key, program_id in enumerate(program_ids)
        ]

    @staticmethod
    def _sysdig_map(
        map_id=41,
        *,
        collector_pid=None,
        btf_id=7,
        pinned=None,
        **changes,
    ):
        entry = {
            **suite.SYSDIG_EXTRA_EXIT_MAP_SIGNATURE,
            "id": map_id,
            "btf_id": btf_id,
            "pids": (
                [] if collector_pid is None else [{"pid": collector_pid}]
            ),
            "pinned": [] if pinned is None else pinned,
        }
        entry.update(changes)
        return entry

    @staticmethod
    def _sysdig_programs(map_id=41, *, first_program_id=100):
        return [
            {
                "id": first_program_id + key,
                "type": "tracing",
                "name": name,
                "tag": f"{first_program_id + key:016x}",
                "gpl_compatible": True,
                "jited": True,
                "map_ids": [map_id] if key <= 5 else [],
            }
            for key, name in enumerate(suite.SYSDIG_EXTRA_EXIT_PROGRAMS)
        ]

    @classmethod
    def _sysdig_graph(cls, map_id=41, *, first_program_id=100):
        programs = cls._sysdig_programs(
            map_id, first_program_id=first_program_id
        )
        entries = {}
        for key, program in enumerate(programs):
            program_id = int(program["id"])
            entries[key] = {
                "key": key,
                "key_hex": cls._hex_u32(key, prefix=False),
                "value_hex": cls._hex_u32(program_id, prefix=False),
                "program_id": program_id,
                "program_name": program["name"],
                "program_tag": program["tag"],
                "self_map_reference": map_id in program["map_ids"],
            }
        return entries, programs

    @classmethod
    def _ownership(cls, map_id=41, *, collector_pid=9001, btf_id=7):
        entries, _ = cls._sysdig_graph(map_id)
        return {
            "schema": "nodrop.benchmark.sysdig-owned-bpf/v1",
            "status": "owned-live",
            "collector_pid": collector_pid,
            "map": cls._sysdig_map(
                map_id, collector_pid=collector_pid, btf_id=btf_id
            ),
            "graph": {"entries": list(entries.values())},
        }

    @staticmethod
    def _armed_snapshot(
        *tids,
        map_id=51,
        btf_id=8,
        owner_proof="bpftool-pids",
    ):
        ordered = sorted(tids)
        return {
            "map_id": map_id,
            "btf_id": btf_id,
            "armed_count": len(ordered),
            "armed_tids": ordered,
            "armed_tids_sha256": hashlib.sha256(
                ",".join(str(tid) for tid in ordered).encode("ascii")
            ).hexdigest(),
            "owner_proof": owner_proof,
        }

    @staticmethod
    def _passive_monotonic(samples=30):
        interval = suite.NODROP_PASSIVE_DRAIN_POLL_INTERVAL_SEC
        values = [0.0]
        for sample in range(1, samples + 1):
            values.extend(
                [
                    (sample - 1) * interval,
                    sample * interval,
                    sample * interval,
                ]
            )
        return values

    @staticmethod
    def _task_identity(tid=363):
        return {
            "tid": tid,
            "tgid": tid,
            "start_ticks": 12345,
            "comm": suite.JOURNALD_COMM,
            "exe": suite.JOURNALD_EXE,
            "exe_dev": 2049,
            "exe_ino": 991,
            "cgroup": suite.JOURNALD_CGROUP,
            "task_state": "S",
            "syscall_nr": 232,
            "syscall_name": "epoll_wait",
            "epoll_fd": 7,
            "wchan": "ep_poll",
            "journal_target_fd": 9,
            "journal_socket_inode": 7654,
            "adapter": "journald-native-empty-dgram/v1",
        }

    @staticmethod
    def _armed_task_diagnostic(
        tid=426,
        *,
        start_ticks=278,
        comm="systemd-udevd",
        exe="/usr/bin/udevadm",
        exe_dev=64769,
        exe_ino=1890,
    ):
        return {
            "tid": tid,
            "start_ticks": start_ticks,
            "comm": comm,
            "exe": exe,
            "exe_dev": exe_dev,
            "exe_ino": exe_ino,
        }

    @staticmethod
    def _stop_wait_proof(*, wchan="nod_bpf_stop", **changes):
        proof = {
            "pid": 7001,
            "start_ticks": 111,
            "task_state": "D",
            "exe_dev": 2049,
            "exe_ino": 992,
            "syscall_nr": 16,
            "control_fd": 20,
            "request": suite.NODROP_STOP_IOCTL,
            "control_path": "/proc/nodrop_bpf",
            "wchan": wchan,
            "proof": "x86-64-stop-recording-ioctl-wait/v1",
        }
        proof.update(changes)
        return proof

    @staticmethod
    def _stop_queue_proof(*, baseline_lines=5, stop_pending_line=6):
        return {
            "schema": "nodrop.collector.stop-queue-proof/v1",
            "collector_pid": 7001,
            "collector_start_ticks": 111,
            "stop_attempt": 1,
            "collector_log": "collector.log",
            "baseline_lines": baseline_lines,
            "baseline_bytes": 128,
            "baseline_sha256": "1" * 64,
            "sys_exit_detached_line": baseline_lines,
            "stop_pending_line": stop_pending_line,
            "prefix_lines": stop_pending_line,
            "prefix_bytes": 160,
            "prefix_sha256": "2" * 64,
            "proof": "post-rearm-stop-pending/v1",
        }

    def test_bpf_inventory_comparison_uses_stable_object_signatures(self):
        before_program = {
            "id": 10,
            "type": "tracing",
            "name": "stable_prog",
            "tag": "0123456789abcdef",
            "gpl_compatible": True,
            "jited": True,
            "map_ids": [20],
            "pids": [{"pid": 100}],
        }
        after_program = {
            **before_program,
            "id": 110,
            "map_ids": [120],
            "pids": [{"pid": 200}],
        }
        before_map = {
            "id": 20,
            "type": "hash",
            "name": "stable_map",
            "flags": 0,
            "bytes_key": 4,
            "bytes_value": 8,
            "max_entries": 16,
            "bytes_memlock": 4096,
            "owner_prog_type": "tracing",
            "owner_jited": True,
            "frozen": 0,
            "pinned": ["/sys/fs/bpf/z", "/sys/fs/bpf/a"],
            "btf_id": 3,
            "pids": [100],
        }
        after_map = {
            **before_map,
            "id": 120,
            "pinned": ["/sys/fs/bpf/a", "/sys/fs/bpf/z"],
            "btf_id": 99,
            "pids": [200],
        }
        before = {
            "prog": [before_program],
            "map": [before_map],
            "link": [
                {
                    "id": 30,
                    "prog_id": 10,
                    "type": "tracing",
                    "attach_type": "fentry",
                }
            ],
        }
        after = {
            "prog": [after_program],
            "map": [after_map],
            "link": [
                {
                    "id": 130,
                    "prog_id": 110,
                    "type": "tracing",
                    "attach_type": "fentry",
                }
            ],
        }

        evidence = suite.compare_bpf_inventories(before, after)

        self.assertEqual(evidence["status"], "restored")
        self.assertEqual(evidence["differences"], {})
        self.assertEqual(
            evidence["known_system_program_churn"],
            {"removed": [], "added": []},
        )

    def test_known_system_program_churn_is_recorded_but_not_a_failure(self):
        before = {
            "prog": [
                {
                    "id": 1,
                    "type": "cgroup_device",
                    "name": "sd_devices",
                    "tag": "0000000000000001",
                }
            ],
            "map": [],
            "link": [],
        }
        after = {
            "prog": [
                {
                    "id": 2,
                    "type": "cgroup_device",
                    "name": "sd_devices",
                    "tag": "0000000000000002",
                },
                {
                    "id": 3,
                    "type": "cgroup_skb",
                    "name": "sd_fw_ingress",
                    "tag": "0000000000000003",
                },
            ],
            "map": [],
            "link": [],
        }

        evidence = suite.compare_bpf_inventories(before, after)

        self.assertEqual(evidence["status"], "restored")
        self.assertEqual(evidence["differences"], {})
        self.assertEqual(
            len(evidence["known_system_program_churn"]["removed"]), 1
        )
        self.assertEqual(
            len(evidence["known_system_program_churn"]["added"]), 2
        )

    def test_unknown_program_signature_change_fails_restoration(self):
        before = {
            "prog": [{"id": 1, "type": "tracing", "name": "x", "tag": "a"}],
            "map": [],
            "link": [],
        }
        after = {
            "prog": [{"id": 2, "type": "tracing", "name": "x", "tag": "b"}],
            "map": [],
            "link": [],
        }

        evidence = suite.compare_bpf_inventories(before, after)

        self.assertEqual(evidence["status"], "changed")
        self.assertEqual(set(evidence["differences"]), {"programs"})

    def test_prog_array_dump_is_exact_little_endian_and_rejects_bad_shapes(self):
        raw = self._prog_array_dump([100, 101, 102])
        parsed = suite.parse_prog_array_dump(raw)
        self.assertEqual(list(parsed), [0, 1, 2])
        self.assertEqual(parsed[2]["program_id"], 102)
        self.assertEqual(parsed[2]["key_hex"], ["02", "00", "00", "00"])
        self.assertEqual(parsed[2]["value_hex"], ["66", "00", "00", "00"])

        invalid_values = {
            "non-list": {},
            "non-object": ["bad"],
            "short-key": [{"key": ["0x00"], "value": self._hex_u32(1)}],
            "bad-byte": [
                {
                    "key": ["0xgg", "0x00", "0x00", "0x00"],
                    "value": self._hex_u32(1),
                }
            ],
            "duplicate": [raw[0], raw[0]],
        }
        for label, value in invalid_values.items():
            with self.subTest(label=label), self.assertRaises(suite.BpfCleanupError):
                suite.parse_prog_array_dump(value)

    def test_modern_program_graph_requires_exact_names_keys_and_self_cycle(self):
        self.assertEqual(
            suite.SYSDIG_EXTRA_EXIT_PROGRAMS[10],
            "t1_open_by_handle_at_x",
        )
        entries, programs = self._sysdig_graph()
        by_id = {int(program["id"]): program for program in programs}
        graph = suite.SysdigComparisonSuite._validate_modern_program_graph(
            41, entries, by_id
        )
        self.assertEqual(len(graph["entries"]), 13)
        self.assertTrue(all(item["self_map_reference"] for item in graph["entries"][:6]))

        missing = dict(entries)
        missing.pop(12)
        wrong_name = {key: dict(value) for key, value in by_id.items()}
        wrong_name[100]["name"] = "not_sysdig"
        no_cycle = {key: dict(value) for key, value in by_id.items()}
        no_cycle[100]["map_ids"] = []
        failures = {
            "missing key": (missing, by_id, "exact 13-key graph"),
            "wrong program": (entries, wrong_name, "expected"),
            "missing self-map": (entries, no_cycle, "tail-call cycle"),
        }
        for label, (candidate_entries, candidate_programs, message) in failures.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                suite.BpfCleanupError, message
            ):
                suite.SysdigComparisonSuite._validate_modern_program_graph(
                    41, candidate_entries, candidate_programs
                )

    def test_modern_bpf_ownership_records_only_an_exact_live_graph(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            candidate = self._sysdig_map(collector_pid=9001)
            entries, programs = self._sysdig_graph()
            loaded = {"prog": programs, "map": [candidate], "link": []}
            with mock.patch.object(
                runner, "_bpf_inventory", return_value=loaded
            ), mock.patch.object(
                runner, "_bpftool_map_dump_or_none", return_value=entries
            ), mock.patch.object(
                runner, "_bpftool_object_or_none", return_value=dict(candidate)
            ):
                evidence = runner._record_modern_bpf_ownership(
                    {"prog": [], "map": [], "link": []}, 9001, case_dir
                )

            self.assertEqual(evidence["status"], "owned-live")
            self.assertEqual(evidence["map"]["id"], 41)
            self.assertEqual(len(evidence["graph"]["entries"]), 13)
            self.assertTrue((case_dir / "bpf.loaded.json").is_file())
            self.assertTrue((case_dir / "bpf-owned-start.json").is_file())

    def test_modern_bpf_ownership_falls_back_to_exact_proc_fdinfo_map_id(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            candidate = self._sysdig_map(collector_pid=None)
            candidate.pop("pids")
            entries, programs = self._sysdig_graph()
            loaded = {"prog": programs, "map": [candidate], "link": []}
            with mock.patch.object(
                runner, "_bpf_inventory", return_value=loaded
            ), mock.patch.object(
                runner, "_bpftool_map_dump_or_none", return_value=entries
            ), mock.patch.object(
                runner, "_bpftool_object_or_none", return_value=dict(candidate)
            ), mock.patch.object(
                runner, "_process_bpf_map_ids", return_value={41}
            ) as owner:
                evidence = runner._record_modern_bpf_ownership(
                    {"prog": [], "map": [], "link": []}, 9001, case_dir
                )

            self.assertEqual(evidence["owner_proof"], "proc-fdinfo-map-id")
            self.assertEqual(owner.call_count, 2)

            with mock.patch.object(
                runner, "_bpf_inventory", return_value=loaded
            ), mock.patch.object(
                runner, "_bpftool_map_dump_or_none", return_value=entries
            ), mock.patch.object(
                runner, "_bpftool_object_or_none", return_value=dict(candidate)
            ), mock.patch.object(
                runner, "_process_bpf_map_ids", return_value=set()
            ), self.assertRaisesRegex(
                suite.BpfCleanupError, "lacks live collector ownership"
            ):
                runner._record_modern_bpf_ownership(
                    {"prog": [], "map": [], "link": []}, 9001, case_dir
                )

    def test_modern_bpf_ownership_rejects_pinned_foreign_or_changed_map(self):
        entries, programs = self._sysdig_graph()
        failures = (
            (
                "pinned",
                self._sysdig_map(collector_pid=9001, pinned=["/sys/fs/bpf/x"]),
                None,
                "pinned",
            ),
            (
                "foreign owner",
                self._sysdig_map(collector_pid=7777),
                None,
                "lacks live collector ownership",
            ),
            (
                "BTF drift",
                self._sysdig_map(collector_pid=9001),
                self._sysdig_map(collector_pid=9001, btf_id=8),
                "BTF identity changed",
            ),
            (
                "confirmed foreign owner",
                self._sysdig_map(collector_pid=9001),
                self._sysdig_map(collector_pid=7777),
                "collector ownership changed",
            ),
        )
        for label, candidate, confirmed, message in failures:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                loaded = {"prog": programs, "map": [candidate], "link": []}
                with mock.patch.object(
                    runner, "_bpf_inventory", return_value=loaded
                ), mock.patch.object(
                    runner, "_bpftool_map_dump_or_none", return_value=entries
                ), mock.patch.object(
                    runner,
                    "_bpftool_object_or_none",
                    return_value=confirmed or candidate,
                ), self.assertRaisesRegex(suite.BpfCleanupError, message):
                    runner._record_modern_bpf_ownership(
                        {"prog": [], "map": [], "link": []},
                        9001,
                        Path(temp),
                    )

    def test_modern_bpf_cleanup_accepts_natural_release_without_deletion(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            with mock.patch.object(
                runner, "_bpftool_object_or_none", return_value=None
            ), mock.patch.object(suite, "run_command") as run:
                runner._cleanup_owned_modern_bpf(self._ownership(), case_dir)

            run.assert_not_called()
            evidence = json.loads(
                (case_dir / "bpf-owned-cleanup.json").read_text(encoding="utf-8")
            )
            self.assertEqual(evidence["status"], "released")
            self.assertEqual(evidence["method"], "natural")
            self.assertEqual(evidence["deletions"], [])

    def test_modern_bpf_cleanup_verifies_then_deletes_exact_graph(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            current = self._sysdig_map(collector_pid=None)
            entries, programs = self._sysdig_graph()
            object_states = [current] * 11 + [None]
            with mock.patch.object(
                runner, "_bpftool_object_or_none", side_effect=object_states
            ), mock.patch.object(
                runner, "_bpftool_map_dump_or_none", return_value=entries
            ), mock.patch.object(
                runner,
                "_bpf_inventory",
                return_value={"prog": programs, "map": [current], "link": []},
            ), mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as run, mock.patch.object(suite.time, "sleep"):
                runner._cleanup_owned_modern_bpf(self._ownership(), case_dir)

            self.assertEqual(run.call_count, 13)
            deleted_keys = [
                int.from_bytes(
                    bytes.fromhex("".join(call.args[0][-4:])), "little"
                )
                for call in run.call_args_list
            ]
            self.assertEqual(deleted_keys, [*range(6, 13), *range(0, 6)])
            evidence = json.loads(
                (case_dir / "bpf-owned-cleanup.json").read_text(encoding="utf-8")
            )
            self.assertEqual(evidence["status"], "released")
            self.assertEqual(evidence["method"], "verified-tailcall-key-delete")
            self.assertEqual(len(evidence["deletions"]), 13)

    def test_modern_bpf_cleanup_rejects_map_identity_mismatches(self):
        failures = (
            (
                "metadata",
                self._sysdig_map(collector_pid=None, max_entries=12),
                "metadata changed",
            ),
            (
                "BTF",
                self._sysdig_map(collector_pid=None, btf_id=8),
                "BTF identity changed",
            ),
            (
                "pinned",
                self._sysdig_map(
                    collector_pid=None, pinned=["/sys/fs/bpf/foreign"]
                ),
                "became pinned",
            ),
            (
                "process owner",
                self._sysdig_map(collector_pid=7777),
                "live or foreign process owner",
            ),
        )
        for label, current, message in failures:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                with mock.patch.object(
                    runner, "_bpftool_object_or_none", return_value=current
                ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                    suite.BpfCleanupError, message
                ):
                    runner._cleanup_owned_modern_bpf(
                        self._ownership(), Path(temp)
                    )
                evidence = json.loads(
                    (Path(temp) / "bpf-owned-cleanup.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(evidence["status"], "failed")
                self.assertIn("error", evidence)

    def test_modern_bpf_cleanup_rejects_graph_and_program_mismatches(self):
        entries, programs = self._sysdig_graph()
        changed_entry = {key: dict(value) for key, value in entries.items()}
        changed_entry[12]["program_id"] = 9999
        changed_programs = [dict(program) for program in programs]
        changed_programs[12]["tag"] = "changed"
        lost_cycle = [dict(program) for program in programs]
        lost_cycle[0]["map_ids"] = []
        failures = (
            ("entry", changed_entry, programs, "key 12 changed"),
            ("program", entries, changed_programs, "program identity changed"),
            ("cycle", entries, lost_cycle, "lost its self-map proof"),
        )
        for label, current_entries, current_programs, message in failures:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                current = self._sysdig_map(collector_pid=None)
                with mock.patch.object(
                    runner, "_bpftool_object_or_none", return_value=current
                ), mock.patch.object(
                    runner,
                    "_bpftool_map_dump_or_none",
                    return_value=current_entries,
                ), mock.patch.object(
                    runner,
                    "_bpf_inventory",
                    return_value={
                        "prog": current_programs,
                        "map": [current],
                        "link": [],
                    },
                ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                    suite.BpfCleanupError, message
                ):
                    runner._cleanup_owned_modern_bpf(
                        self._ownership(), Path(temp)
                    )

    def test_modern_bpf_cleanup_fails_when_delete_or_release_does_not_complete(self):
        entries, programs = self._sysdig_graph()
        current = self._sysdig_map(collector_pid=None)
        failures = (
            (
                "delete",
                subprocess.CompletedProcess([], 1, "", "permission denied"),
                "failed to delete",
            ),
            (
                "release",
                subprocess.CompletedProcess([], 0, "", ""),
                "remained after verified key deletion",
            ),
        )
        for label, delete_result, message in failures:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                with mock.patch.object(
                    runner, "_bpftool_object_or_none", return_value=current
                ), mock.patch.object(
                    runner, "_bpftool_map_dump_or_none", return_value=entries
                ), mock.patch.object(
                    runner,
                    "_bpf_inventory",
                    return_value={"prog": programs, "map": [current], "link": []},
                ), mock.patch.object(
                    suite, "run_command", return_value=delete_result
                ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                    suite.BpfCleanupError, message
                ):
                    runner._cleanup_owned_modern_bpf(
                        self._ownership(), Path(temp)
                    )

    def test_armed_map_dump_sorts_tids_and_rejects_non_exact_markers(self):
        raw = [
            {"key": self._hex_u32(363), "value": ["0x01"]},
            {"key": self._hex_u32(12), "value": ["0x01"]},
        ]
        self.assertEqual(suite.parse_armed_tid_dump(raw), [12, 363])

        invalid_values = {
            "non-list": {},
            "non-object": ["bad"],
            "short-key": [{"key": ["0x01"], "value": ["0x01"]}],
            "zero tid": [
                {"key": self._hex_u32(0), "value": ["0x01"]}
            ],
            "wrong marker": [
                {"key": self._hex_u32(1), "value": ["0x00"]}
            ],
            "wide marker": [
                {"key": self._hex_u32(1), "value": ["0x01", "0x00"]}
            ],
            "duplicate": [raw[0], raw[0]],
        }
        for label, value in invalid_values.items():
            with self.subTest(label=label), self.assertRaises(
                suite.NoDropDrainPending
            ):
                suite.parse_armed_tid_dump(value)

    def test_armed_map_snapshot_authenticates_owner_identity_and_dump(self):
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        collector_pid = 7001
        candidate = {
            **suite.NODROP_ARMED_MAP_SIGNATURE,
            "id": 51,
            "btf_id": 8,
            "pids": [{"pid": collector_pid}],
            "pinned": [],
        }
        dump = [
            {"key": self._hex_u32(363), "value": ["0x01"]},
            {"key": self._hex_u32(12), "value": ["0x01"]},
        ]
        with mock.patch.object(
            runner,
            "_bpf_inventory",
            return_value={"prog": [], "map": [candidate], "link": []},
        ), mock.patch.object(
            runner, "_bpftool_object_or_none", return_value=dict(candidate)
        ), mock.patch.object(
            suite,
            "run_command",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(dump), ""),
        ) as run:
            snapshot = runner._snapshot_nodrop_armed(collector_pid)

        self.assertEqual(snapshot["armed_tids"], [12, 363])
        self.assertEqual(snapshot["armed_count"], 2)
        run.assert_called_once_with(
            ["bpftool", "-j", "map", "dump", "id", "51"], timeout=20
        )

    def test_armed_map_snapshot_falls_back_to_exact_proc_fdinfo_map_id(self):
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        collector_pid = 7001
        candidate = {
            **suite.NODROP_ARMED_MAP_SIGNATURE,
            "id": 51,
            "btf_id": 8,
            "pinned": [],
        }
        dump = [{"key": self._hex_u32(363), "value": ["0x01"]}]
        with mock.patch.object(
            runner,
            "_bpf_inventory",
            return_value={"prog": [], "map": [candidate], "link": []},
        ), mock.patch.object(
            runner, "_bpftool_object_or_none", return_value=dict(candidate)
        ), mock.patch.object(
            runner, "_process_bpf_map_ids", return_value={51}
        ) as owner, mock.patch.object(
            suite,
            "run_command",
            return_value=subprocess.CompletedProcess([], 0, json.dumps(dump), ""),
        ):
            snapshot = runner._snapshot_nodrop_armed(collector_pid)

        self.assertEqual(snapshot["owner_proof"], "proc-fdinfo-map-id")
        self.assertEqual(snapshot["armed_tids"], [363])
        self.assertEqual(owner.call_count, 2)

        with mock.patch.object(
            runner,
            "_bpf_inventory",
            return_value={"prog": [], "map": [candidate], "link": []},
        ), mock.patch.object(
            runner, "_process_bpf_map_ids", return_value=set()
        ), self.assertRaisesRegex(
            suite.NoDropDrainPending, "lacks the recorded collector owner"
        ):
            runner._snapshot_nodrop_armed(collector_pid)

    def test_journald_wait_proof_requires_exact_proc_socket_identity(self):
        tid = 363
        root = f"/proc/{tid}"
        stat_fields = ["S", *(["0"] * 18), "12345"]
        files = {
            f"{root}/stat": f"{tid} (systemd-journal) " + " ".join(stat_fields),
            f"{root}/comm": suite.JOURNALD_COMM + "\n",
            f"{root}/cgroup": suite.JOURNALD_CGROUP + "\n",
            f"{root}/status": f"Name:\tsystemd-journal\nTgid:\t{tid}\n",
            f"{root}/syscall": "232 7 0 0 0 0 0 0 0\n",
            f"{root}/fdinfo/7": "pos:\t0\ntfd: 9 events: 19 data: 9\n",
            "/proc/net/unix": (
                "Num RefCount Protocol Flags Type St Inode Path\n"
                "0000: 00000002 00000000 00010000 0002 01 7654 "
                f"{suite.JOURNALD_NATIVE_SOCKET}\n"
            ),
            f"{root}/wchan": "ep_poll\n",
        }

        def read_text(path, *args, **kwargs):
            return files[str(path)]

        def readlink(path):
            value = str(path)
            if value == f"{root}/exe":
                return suite.JOURNALD_EXE
            if value == f"{root}/fd/7":
                return "anon_inode:[eventpoll]"
            if value == f"{root}/fd/9":
                return "socket:[7654]"
            raise OSError(f"unexpected readlink: {value}")

        with mock.patch.object(
            Path, "read_text", autospec=True, side_effect=read_text
        ), mock.patch.object(
            Path,
            "stat",
            autospec=True,
            return_value=SimpleNamespace(
                st_mode=suite.stat.S_IFSOCK | 0o660, st_uid=0
            ),
        ), mock.patch.object(
            suite.os, "readlink", side_effect=readlink
        ), mock.patch.object(
            suite.os,
            "stat",
            return_value=SimpleNamespace(st_dev=2049, st_ino=991),
        ), mock.patch.object(
            suite.platform, "machine", return_value="x86_64"
        ):
            proof = suite.SysdigComparisonSuite._read_journald_wait_proof(tid)

        self.assertEqual(proof["tid"], tid)
        self.assertEqual(proof["syscall_name"], "epoll_wait")
        self.assertEqual(proof["journal_target_fd"], 9)
        self.assertEqual(proof["journal_socket_inode"], 7654)

    def test_journald_wait_proof_rejects_identity_before_socket_cardinality(self):
        tid = 426
        root = f"/proc/{tid}"
        stat_fields = ["S", *(["0"] * 18), "278"]
        cases = (
            (
                "comm",
                "systemd-udevd",
                "/usr/bin/udevadm",
                "0::/system.slice/systemd-udevd.service/udev",
                "armed task comm 'systemd-udevd' is not journald",
            ),
            (
                "executable",
                suite.JOURNALD_COMM,
                "/usr/bin/udevadm",
                suite.JOURNALD_CGROUP,
                "armed task executable '/usr/bin/udevadm' is not journald",
            ),
            (
                "cgroup",
                suite.JOURNALD_COMM,
                suite.JOURNALD_EXE,
                "0::/system.slice/systemd-udevd.service/udev",
                "armed task is outside systemd-journald.service",
            ),
        )

        for label, comm, executable, cgroup, expected in cases:
            with self.subTest(label=label):
                files = {
                    f"{root}/stat": f"{tid} ({comm}) "
                    + " ".join(stat_fields),
                    f"{root}/comm": comm + "\n",
                    f"{root}/cgroup": cgroup + "\n",
                    f"{root}/status": f"Name:\t{comm}\nTgid:\t{tid}\n",
                }

                def read_text(path, *args, **kwargs):
                    value = str(path)
                    if value not in files:
                        raise AssertionError(
                            "socket evidence was read for unsupported task: "
                            + value
                        )
                    return files[value]

                def readlink(path):
                    value = str(path)
                    if value == f"{root}/exe":
                        return executable
                    raise OSError(f"unexpected readlink: {value}")

                with mock.patch.object(
                    Path, "read_text", autospec=True, side_effect=read_text
                ), mock.patch.object(
                    suite.os, "readlink", side_effect=readlink
                ), mock.patch.object(
                    suite.os,
                    "stat",
                    return_value=SimpleNamespace(st_dev=64769, st_ino=1890),
                ), self.assertRaisesRegex(
                    suite.NoDropDrainPending, expected
                ):
                    suite.SysdigComparisonSuite._read_journald_wait_proof(tid)

    def test_collector_stop_wait_proof_binds_exact_ioctl_and_control_fd(self):
        with tempfile.TemporaryDirectory() as temp:
            nodrop_bin = Path(temp) / "nodrop"
            nodrop_bin.write_bytes(b"pinned")
            binary_stat = nodrop_bin.stat()
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.nodrop_bin = nodrop_bin
            pid = 7001
            root = f"/proc/{pid}"

            def read_text(path, *args, **kwargs):
                value = str(path)
                if value == f"{root}/syscall":
                    return f"16 9 {suite.NODROP_STOP_IOCTL} 0 0 0 0 0 0\n"
                if value == f"{root}/wchan":
                    return "wait_woken\n"
                raise OSError(f"unexpected read: {value}")

            task = {
                "start_ticks": 111,
                "comm": "nodrop",
                "exe": str(nodrop_bin),
                "exe_dev": binary_stat.st_dev,
                "exe_ino": binary_stat.st_ino,
            }
            with mock.patch.object(
                runner, "_process_identity", return_value=(111, "D")
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=task
            ), mock.patch.object(
                Path, "read_text", autospec=True, side_effect=read_text
            ), mock.patch.object(
                suite.os,
                "readlink",
                return_value="/proc/nodrop_bpf",
            ), mock.patch.object(
                suite.platform, "machine", return_value="x86_64"
            ):
                proof = runner._read_collector_stop_wait_proof(pid, 111)

            self.assertEqual(proof["request"], suite.NODROP_STOP_IOCTL)
            self.assertEqual(proof["control_fd"], 9)
            self.assertEqual(proof["control_path"], "/proc/nodrop_bpf")

    def test_post_rearm_stop_queue_proof_binds_new_complete_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            log_path = case_dir / "collector.log"
            baseline_text = (
                "nodrop-bpf-drain=admission-closed\n"
                "nodrop-bpf-drain=sys-enter-detached\n"
                "nodrop-bpf-drain=sys-exit-detached\n"
            )
            log_path.write_text(baseline_text, encoding="utf-8")
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            with mock.patch.object(
                runner, "_process_identity", return_value=(111, "D")
            ):
                baseline = runner._wait_collector_log_baseline(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=case_dir,
                )
                self.assertIsNotNone(baseline)
                with log_path.open("a", encoding="utf-8") as stream:
                    stream.write("nodrop-bpf-drain=stop-pending\n")
                queue_proof = runner._wait_collector_stop_queue_proof(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    stop_attempt=1,
                    case_dir=case_dir,
                    baseline=baseline,
                )

            self.assertIsNotNone(queue_proof)
            assert baseline is not None and queue_proof is not None
            prefix = log_path.read_bytes()
            self.assertEqual(
                set(queue_proof),
                {
                    "schema",
                    "collector_pid",
                    "collector_start_ticks",
                    "stop_attempt",
                    "collector_log",
                    "baseline_lines",
                    "baseline_bytes",
                    "baseline_sha256",
                    "sys_exit_detached_line",
                    "stop_pending_line",
                    "prefix_lines",
                    "prefix_bytes",
                    "prefix_sha256",
                    "proof",
                },
            )
            self.assertEqual(queue_proof["baseline_lines"], 3)
            self.assertEqual(queue_proof["sys_exit_detached_line"], 3)
            self.assertEqual(queue_proof["stop_pending_line"], 4)
            self.assertEqual(queue_proof["prefix_lines"], 4)
            self.assertEqual(queue_proof["prefix_bytes"], len(prefix))
            self.assertEqual(
                queue_proof["baseline_sha256"],
                hashlib.sha256(baseline_text.encode("utf-8")).hexdigest(),
            )
            self.assertEqual(
                queue_proof["prefix_sha256"], hashlib.sha256(prefix).hexdigest()
            )

    def test_stop_queue_proof_rejects_prefix_change_or_truncation(self):
        mutations = ("replacement", "truncation")
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                case_dir = Path(temp)
                log_path = case_dir / "collector.log"
                baseline_text = (
                    "nodrop-bpf-drain=admission-closed\n"
                    "nodrop-bpf-drain=sys-exit-detached\n"
                )
                log_path.write_text(baseline_text, encoding="utf-8")
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                with mock.patch.object(
                    runner, "_process_identity", return_value=(111, "D")
                ):
                    baseline = runner._wait_collector_log_baseline(
                        collector_pid=7001,
                        collector_start_ticks=111,
                        case_dir=case_dir,
                    )
                    self.assertIsNotNone(baseline)
                    if mutation == "replacement":
                        log_path.write_text(
                            baseline_text.replace("admission", "replaceme"),
                            encoding="utf-8",
                        )
                    else:
                        log_path.write_text(
                            "nodrop-bpf-drain=admission-closed\n",
                            encoding="utf-8",
                        )
                    with self.assertRaisesRegex(
                        suite.NoDropDrainPending,
                        "prefix changed|truncated|replaced",
                    ):
                        runner._wait_collector_stop_queue_proof(
                            collector_pid=7001,
                            collector_start_ticks=111,
                            stop_attempt=1,
                            case_dir=case_dir,
                            baseline=baseline,
                        )

    def test_stop_queue_proof_requires_a_new_marker_after_baseline(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            log_path = case_dir / "collector.log"
            log_path.write_text(
                "nodrop-bpf-drain=sys-exit-detached\n"
                "nodrop-bpf-drain=stop-pending\n",
                encoding="utf-8",
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            with mock.patch.object(
                runner, "_process_identity", return_value=(111, "D")
            ):
                baseline = runner._wait_collector_log_baseline(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=case_dir,
                )
                self.assertIsNotNone(baseline)
                with log_path.open("ab") as stream:
                    stream.write(b"nodrop-bpf-drain=stop-pending")
                with mock.patch.object(
                    suite.time, "monotonic", side_effect=[0.0, 0.0, 13.0]
                ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                    suite.NoDropDrainPending, "new post-rearm stop-pending"
                ):
                    runner._wait_collector_stop_queue_proof(
                        collector_pid=7001,
                        collector_start_ticks=111,
                        stop_attempt=1,
                        case_dir=case_dir,
                        baseline=baseline,
                    )

    def test_stop_queue_proof_returns_natural_when_collector_exits(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            log_path = case_dir / "collector.log"
            log_path.write_text(
                "nodrop-bpf-drain=sys-exit-detached\n", encoding="utf-8"
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            with mock.patch.object(
                runner, "_process_identity", return_value=(111, "D")
            ):
                baseline = runner._wait_collector_log_baseline(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=case_dir,
                )
            self.assertIsNotNone(baseline)
            with mock.patch.object(
                runner, "_process_identity", return_value=None
            ):
                self.assertIsNone(
                    runner._wait_collector_stop_queue_proof(
                        collector_pid=7001,
                        collector_start_ticks=111,
                        stop_attempt=1,
                        case_dir=case_dir,
                        baseline=baseline,
                    )
                )

    def test_stop_queue_proof_rejects_retry_error_or_marker_reordering(self):
        mutations = (
            (
                "retry",
                "nodrop-bpf-teardown phase=stop-recording retry error=-110 "
                "(Connection timed out)\n"
                "nodrop-bpf-drain=stop-pending\n",
                "STOP retry error",
            ),
            (
                "ordering",
                "nodrop-bpf-drain=kernel-stop-complete\n"
                "nodrop-bpf-drain=stop-pending\n",
                "followed kernel-stop-complete",
            ),
        )
        for label, appended, message in mutations:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                case_dir = Path(temp)
                log_path = case_dir / "collector.log"
                log_path.write_text(
                    "nodrop-bpf-drain=sys-exit-detached\n", encoding="utf-8"
                )
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                with mock.patch.object(
                    runner, "_process_identity", return_value=(111, "D")
                ):
                    baseline = runner._wait_collector_log_baseline(
                        collector_pid=7001,
                        collector_start_ticks=111,
                        case_dir=case_dir,
                    )
                    self.assertIsNotNone(baseline)
                    with log_path.open("a", encoding="utf-8") as stream:
                        stream.write(appended)
                    with self.assertRaisesRegex(
                        suite.NoDropDrainPending, message
                    ):
                        runner._wait_collector_stop_queue_proof(
                            collector_pid=7001,
                            collector_start_ticks=111,
                            stop_attempt=1,
                            case_dir=case_dir,
                            baseline=baseline,
                        )

    def test_stop_liveness_allows_outer_pending_but_rejects_kernel_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "case"
            case_dir.mkdir(parents=True)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.out_dir = root
            runner.artifacts = []
            (case_dir / "collector.stop.01.stderr.log").write_text(
                "nodrop_bpf_ctl stop pending: collector pid=7001 is draining\n",
                encoding="utf-8",
            )
            clean_log = (
                "nodrop-bpf-drain=admission-closed\n"
                "nodrop-bpf-drain=sys-enter-detached\n"
                "nodrop-bpf-drain=armed-wait tid=363\n"
                "nodrop-bpf-drain=sys-exit-detached\n"
                "nodrop-bpf-drain=stop-pending\n"
                "nodrop-bpf-drain=stop-pending\n"
                "nodrop-bpf-drain=kernel-stop-complete\n"
                "nodrop-bpf-drain=runtime-disabled\n"
            )
            (case_dir / "collector.log").write_text(
                clean_log, encoding="utf-8"
            )

            evidence = runner._validate_nodrop_stop_liveness(
                case_dir, stop_attempts=2
            )
            self.assertEqual(evidence["status"], "ok")
            self.assertEqual(
                evidence["outer_stop_pending_logs"],
                ["collector.stop.01.stderr.log"],
            )
            self.assertEqual(evidence["stop_pending_lines"], 2)
            self.assertEqual(evidence["stop_recording_retry_errors"], [])

            (case_dir / "collector.log").write_text(
                clean_log.replace(
                    "nodrop-bpf-drain=kernel-stop-complete\n",
                    "nodrop-bpf-teardown phase=stop-recording retry "
                    "error=-110 (Connection timed out)\n"
                    "nodrop-bpf-drain=kernel-stop-complete\n",
                ),
                encoding="utf-8",
            )
            runner.artifacts = []
            with self.assertRaisesRegex(
                RuntimeError, "not stop-liveness-clean"
            ):
                runner._validate_nodrop_stop_liveness(
                    case_dir, stop_attempts=2
                )
            rejected = json.loads(
                (case_dir / "nodrop.stop-liveness.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(rejected["status"], "rejected")
            self.assertEqual(
                rejected["stop_recording_retry_errors"],
                [{"error": -110, "line": 7}],
            )

    def test_successful_nodrop_stop_invokes_liveness_acceptance_gate(self):
        source = (TEST_DIR / "sysdig_comparison_suite.py").read_text(
            encoding="utf-8"
        )
        start = source.index("    def _stop_nodrop(")
        end = source.index("    def _start_sysdig(", start)
        stop_source = source[start:end]
        gate = stop_source.index("self._validate_nodrop_stop_liveness(")
        success_return = stop_source.index("return receipt, stats")
        self.assertLess(gate, success_return)
        for role in (
            "nodrop-state-before-stop",
            "nodrop-stop-stderr",
            "nodrop-drain",
            "nodrop-collector-log",
        ):
            self.assertIn(f'"{role}"', stop_source)

    def test_journald_rearm_rejects_task_or_socket_identity_drift(self):
        runner = suite.SysdigComparisonSuite.__new__(
            suite.SysdigComparisonSuite
        )
        expected = self._task_identity()
        stable_identity = {
            key: expected[key]
            for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
        } | {"exe": suite.JOURNALD_EXE}
        failures = (
            (
                "task",
                dict(stable_identity, start_ticks=12346),
                expected,
                "task identity changed",
            ),
            (
                "socket",
                stable_identity,
                dict(expected, journal_socket_inode=7655),
                "wait resource identity changed",
            ),
        )
        for label, identity, rearmed, message in failures:
            with self.subTest(label=label), mock.patch.object(
                runner, "_read_task_identity", return_value=identity
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=rearmed
            ), self.assertRaisesRegex(suite.NoDropDrainPending, message):
                runner._wait_journald_rearm_proof(363, expected)

    def test_pending_drain_accepts_natural_shrink_without_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[self._armed_snapshot(363), self._armed_snapshot()],
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                return_value=self._armed_task_diagnostic(tid=363),
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=suite.NoDropDrainPending("not proven journald"),
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(suite.time, "sleep"):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(evidence["status"], "natural")
            self.assertEqual(evidence["natural_tids"], [363])
            proof.assert_called_once_with(363)
            socket_factory.assert_not_called()

    def test_unknown_singleton_passive_observation_allows_natural_empty(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            single = self._armed_snapshot(426)
            snapshots = mock.Mock(
                side_effect=[single, single, single, self._armed_snapshot()]
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                return_value=self._armed_task_diagnostic(),
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=suite.NoDropDrainPending(
                    "armed task comm 'systemd-udevd' is not journald"
                ),
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(evidence["status"], "natural")
            self.assertEqual(evidence["natural_tids"], [426])
            self.assertEqual(
                [row["armed_tids"] for row in evidence["passive_poll"]],
                [[426], []],
            )
            self.assertEqual(evidence["passive_final"]["armed_tids"], [])
            self.assertNotIn("task_authentication_error", evidence)
            self.assertNotIn("pending_reason", evidence)
            self.assertEqual(evidence["wake_sequence"], [])
            proof.assert_called_once_with(426)
            socket_factory.assert_not_called()

    def test_pending_drain_wakes_only_proven_single_journald_wait(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
                self._armed_snapshot(),
            ]
            socket_context = mock.MagicMock()
            wake = socket_context.__enter__.return_value
            wake.sendto.return_value = 0
            stop_proof = self._stop_wait_proof()
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[stop_proof, dict(stop_proof)],
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner,
                "_read_task_identity",
                return_value={
                    key: proof[key]
                    for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
                }
                | {"exe": suite.JOURNALD_EXE},
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ) as socket_factory, mock.patch.object(suite.time, "sleep"):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(socket_factory.call_count, 2)
            socket_factory.assert_has_calls(
                [
                    mock.call(
                        suite.socket.AF_UNIX,
                        suite.socket.SOCK_DGRAM
                        | suite.socket.SOCK_NONBLOCK,
                    ),
                    mock.call(
                        suite.socket.AF_UNIX,
                        suite.socket.SOCK_DGRAM
                        | suite.socket.SOCK_NONBLOCK,
                    ),
                ]
            )
            self.assertEqual(
                wake.sendto.call_args_list,
                [
                    mock.call(b"", str(suite.JOURNALD_NATIVE_SOCKET)),
                    mock.call(b"", str(suite.JOURNALD_NATIVE_SOCKET)),
                ],
            )
            self.assertEqual(evidence["status"], "two-stage-woken")
            self.assertTrue(evidence["target_identity_unchanged"])
            self.assertTrue(evidence["post_stop_target_identity_unchanged"])
            self.assertEqual(evidence["wake_send_rc"], 0)
            self.assertEqual(evidence["second_wake_send_rc"], 0)
            self.assertEqual(
                evidence["pre_second_nudge_armed"]["armed_count"], 0
            )
            self.assertEqual(
                [item["phase"] for item in evidence["wake_sequence"]],
                ["armed-marker", "post-stop-task-work"],
            )
            self.assertEqual(evidence["post_stop_wait_changed_fields"], [])

    def test_preauthenticated_journald_drift_never_falls_back_to_passive(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                ],
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=[
                    proof,
                    suite.NoDropDrainPending(
                        "journald wait resource identity changed before send"
                    ),
                ],
            ) as wait_proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "journald wait resource identity changed before send",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-01.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(
                evidence["error"],
                "journald wait resource identity changed before send",
            )
            self.assertNotIn("passive_policy", evidence)
            self.assertNotIn("task_authentication_error", evidence)
            self.assertEqual(
                wait_proof.call_args_list,
                [mock.call(363), mock.call(363)],
            )
            socket_factory.assert_not_called()

    def test_phase1_rejects_armed_map_identity_drift_before_first_send(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                    self._armed_snapshot(363, map_id=52),
                ],
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ) as wait_proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "armed-map identity changed before journald wake",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-01.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(evidence["wake_sequence"], [])
            self.assertNotIn("pre_send", evidence)
            self.assertEqual(wait_proof.call_count, 2)
            socket_factory.assert_not_called()

    def test_phase1_poll_rejects_armed_map_identity_drift_after_one_send(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                    self._armed_snapshot(map_id=52),
                ],
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ) as wait_proof, mock.patch.object(
                runner, "_wait_journald_rearm_proof"
            ) as rearm, mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "armed-map identity changed during journald wake poll",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-01.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(
                evidence["wake_sequence"],
                [{"phase": "armed-marker", "send_rc": 0}],
            )
            self.assertEqual(socket_factory.call_count, 1)
            self.assertEqual(wait_proof.call_count, 3)
            rearm.assert_not_called()

    def test_phase1_map_unavailable_collector_exit_is_explicit_and_has_no_second_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            stable_identity = {
                key: proof[key]
                for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
            } | {"exe": suite.JOURNALD_EXE}
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                    self._armed_snapshot(363),
                    suite.NoDropDrainPending("armed map unavailable"),
                ],
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner, "_process_start_ticks", return_value=None
            ) as start_ticks, mock.patch.object(
                runner, "_read_task_identity", return_value=stable_identity
            ), mock.patch.object(
                runner, "_wait_journald_rearm_proof"
            ) as rearm, mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(evidence["status"], "woken-collector-exited")
            self.assertTrue(evidence["collector_exited"])
            self.assertTrue(evidence["target_identity_unchanged"])
            self.assertEqual(
                evidence["wake_sequence"],
                [{"phase": "armed-marker", "send_rc": 0}],
            )
            self.assertEqual(
                evidence["poll"],
                [{"armed_count": 0, "collector_exited": True}],
            )
            self.assertEqual(socket_factory.call_count, 1)
            start_ticks.assert_called_once_with(7001)
            rearm.assert_not_called()

    def test_natural_journald_marker_clear_still_gets_exact_phase2_nudge(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            stop_proof = self._stop_wait_proof()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(),
                self._armed_snapshot(),
            ]
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            stable_identity = {
                key: proof[key]
                for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
            } | {"exe": suite.JOURNALD_EXE}
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ) as wait_proof, mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[stop_proof, dict(stop_proof)],
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=proof,
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=stable_identity
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(suite.time, "sleep"):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

            self.assertEqual(evidence["status"], "natural-marker-phase2-woken")
            self.assertEqual(
                evidence["wake_sequence"],
                [{"phase": "post-stop-task-work", "send_rc": 0}],
            )
            self.assertEqual(wait_proof.call_count, 2)
            socket_context.__enter__.return_value.sendto.assert_called_once_with(
                b"", str(suite.JOURNALD_NATIVE_SOCKET)
            )

    def test_post_stop_second_nudge_occurs_only_after_both_revalidations(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
                self._armed_snapshot(),
            ]
            order = []
            first_context = mock.MagicMock()
            second_context = mock.MagicMock()
            first_context.__enter__.return_value.sendto.side_effect = (
                lambda *args: order.append("armed-marker-nudge") or 0
            )
            second_context.__enter__.return_value.sendto.side_effect = (
                lambda *args: order.append("post-stop-nudge") or 0
            )

            stop_proof = self._stop_wait_proof()
            stop_calls = 0

            def stop_wait(*args):
                nonlocal stop_calls
                stop_calls += 1
                order.append(
                    "stop-wait-proof"
                    if stop_calls == 1
                    else "stop-wait-recheck"
                )
                return dict(stop_proof)

            def journald_rearm(*args):
                order.append("journald-rearm-proof")
                return proof

            def log_baseline(*args, **kwargs):
                order.append("log-baseline")
                return mock.sentinel.log_baseline

            def queue_proof(*args, **kwargs):
                order.append("queue-proof")
                return self._stop_queue_proof()

            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=stop_wait,
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                side_effect=journald_rearm,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                side_effect=log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                side_effect=queue_proof,
            ), mock.patch.object(
                runner,
                "_read_task_identity",
                return_value={
                    key: proof[key]
                    for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
                }
                | {"exe": suite.JOURNALD_EXE},
            ), mock.patch.object(
                suite.socket,
                "socket",
                side_effect=[first_context, second_context],
            ), mock.patch.object(suite.time, "sleep"):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

            self.assertEqual(
                order,
                [
                    "armed-marker-nudge",
                    "journald-rearm-proof",
                    "log-baseline",
                    "stop-wait-proof",
                    "queue-proof",
                    "stop-wait-recheck",
                    "post-stop-nudge",
                ],
            )

    def test_phase2_reauthenticates_after_gap_and_allows_wchan_change(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            task_proof = self._task_identity()
            first_stop = self._stop_wait_proof(wchan="__synchronize_srcu")
            second_stop = self._stop_wait_proof(wchan="nod_bpf_stop")
            empty = self._armed_snapshot()
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            stable_task = {
                key: task_proof[key]
                for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
            } | {"exe": suite.JOURNALD_EXE}
            evidence = {"wake_sequence": []}
            with mock.patch.object(
                runner,
                "_read_collector_stop_wait_proof",
                side_effect=[
                    first_stop,
                    suite.NoDropDrainPending(
                        "collector is between EINPROGRESS polls"
                    ),
                    second_stop,
                ],
            ), mock.patch.object(
                runner, "_process_identity", return_value=(111, "S")
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=task_proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner, "_snapshot_nodrop_armed", return_value=empty
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=task_proof
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=stable_task
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(suite.time, "sleep") as sleep:
                result = runner._nudge_journald_stop_task_work(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=Path(temp),
                    stop_attempt=1,
                    tid=363,
                    proof=task_proof,
                    empty_snapshot=empty,
                    evidence=evidence,
                    phase_one_wake_sent=False,
                )

            self.assertEqual(result["status"], "natural-marker-phase2-woken")
            self.assertEqual(result["post_stop_wait"], first_stop)
            self.assertEqual(result["post_stop_wait_recheck"], second_stop)
            self.assertEqual(result["post_stop_wait_changed_fields"], ["wchan"])
            sleep.assert_called_once_with(0.01)
            socket_context.__enter__.return_value.sendto.assert_called_once_with(
                b"", str(suite.JOURNALD_NATIVE_SOCKET)
            )

    def test_phase2_never_sends_without_a_new_queue_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            task_proof = self._task_identity()
            stop_proof = self._stop_wait_proof()
            empty = self._armed_snapshot()
            with mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=task_proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                return_value=stop_proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                side_effect=suite.NoDropDrainPending(
                    "no new post-rearm stop-pending marker"
                ),
            ), mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, self.assertRaisesRegex(
                suite.NoDropDrainPending, "no new post-rearm"
            ):
                runner._nudge_journald_stop_task_work(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=Path(temp),
                    stop_attempt=1,
                    tid=363,
                    proof=task_proof,
                    empty_snapshot=empty,
                    evidence={"wake_sequence": []},
                    phase_one_wake_sent=False,
                )
            socket_factory.assert_not_called()

    def test_phase2_rejects_stop_proof_or_final_journald_drift(self):
        runner = suite.SysdigComparisonSuite.__new__(
            suite.SysdigComparisonSuite
        )
        proof = self._task_identity()
        empty = self._armed_snapshot()
        stable_stop = self._stop_wait_proof()
        failures = (
            (
                "stop proof",
                stable_stop,
                self._stop_wait_proof(control_fd=21),
                proof,
                "STOP ioctl stable identity changed",
            ),
            (
                "fresh journald",
                stable_stop,
                dict(stable_stop),
                dict(proof, journal_socket_inode=9999),
                "final pre-send proof",
            ),
        )
        for label, first_stop, second_stop, fresh, message in failures:
            evidence = {"wake_sequence": []}
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp, mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[first_stop, second_stop],
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=proof,
            ), mock.patch.object(
                runner, "_snapshot_nodrop_armed", return_value=empty
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=fresh
            ), mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, self.assertRaisesRegex(
                suite.NoDropDrainPending, message
            ):
                runner._nudge_journald_stop_task_work(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    case_dir=Path(temp),
                    stop_attempt=1,
                    tid=363,
                    proof=proof,
                    empty_snapshot=empty,
                    evidence=evidence,
                    phase_one_wake_sent=True,
                )
            socket_factory.assert_not_called()
            self.assertEqual(evidence["post_stop_wait"], first_stop)
            self.assertEqual(evidence["post_stop_wait_recheck"], second_stop)
            if label == "stop proof":
                self.assertEqual(
                    evidence["post_stop_wait_changed_fields"], ["control_fd"]
                )

    def test_post_stop_second_nudge_fails_closed_without_stop_wait_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
            ]
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            stop_proof = self._stop_wait_proof()
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=suite.NoDropDrainPending("STOP wait not proven"),
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner, "_process_identity", return_value=(111, "S")
            ), mock.patch.object(
                runner,
                "_read_task_identity",
                return_value={
                    key: proof[key]
                    for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
                }
                | {"exe": suite.JOURNALD_EXE},
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                suite.NoDropDrainPending, "STOP wait not proven"
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

            self.assertEqual(
                socket_context.__enter__.return_value.sendto.call_count, 1
            )

    def test_post_stop_second_nudge_rejects_a_rearmed_map(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
                self._armed_snapshot(999),
            ]
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            stop_proof = self._stop_wait_proof()
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[stop_proof, dict(stop_proof)],
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner,
                "_read_task_identity",
                return_value={
                    key: proof[key]
                    for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
                }
                | {"exe": suite.JOURNALD_EXE},
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                suite.NoDropDrainPending, "armed-map was not empty"
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

            self.assertEqual(
                socket_context.__enter__.return_value.sendto.call_count, 1
            )

    def test_post_stop_second_nudge_rejects_armed_map_identity_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
                self._armed_snapshot(
                    owner_proof="proc-fdinfo-map-id"
                ),
            ]
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            stop_proof = self._stop_wait_proof()
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[stop_proof, dict(stop_proof)],
            ), mock.patch.object(
                runner,
                "_wait_journald_rearm_proof",
                return_value=proof,
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner,
                "_read_task_identity",
                return_value={
                    key: proof[key]
                    for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
                }
                | {"exe": suite.JOURNALD_EXE},
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "armed-map identity changed before the post-STOP task-work nudge",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

            self.assertEqual(
                socket_context.__enter__.return_value.sendto.call_count, 1
            )

    def test_pending_drain_rejects_snapshot_growth(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[
                    self._armed_snapshot(363),
                    self._armed_snapshot(363, 364),
                ],
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                return_value=self._armed_task_diagnostic(tid=363),
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=suite.NoDropDrainPending("not proven journald"),
            ), mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending, "gained a marker"
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )
            socket_factory.assert_not_called()

    def test_multi_task_drain_records_ordered_diagnostics_before_pending(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            snapshot = self._armed_snapshot(511, 363)
            snapshots = [snapshot] * 32
            diagnostics = mock.Mock(
                side_effect=[
                    {"tid": 363, "phase": "initial"},
                    {"tid": 511, "phase": "initial"},
                    {"tid": 363, "phase": "passive"},
                    {"tid": 511, "phase": "passive"},
                    {"tid": 363, "phase": "final"},
                    {"tid": 511, "phase": "final"},
                ]
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_armed_task_diagnostics", diagnostics
            ), mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                result = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-01.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                evidence["initial_task_candidates"],
                [
                    {"tid": 363, "phase": "initial"},
                    {"tid": 511, "phase": "initial"},
                ],
            )
            self.assertEqual(
                evidence["passive_task_candidates"],
                [
                    {"tid": 363, "phase": "passive"},
                    {"tid": 511, "phase": "passive"},
                ],
            )
            self.assertEqual(
                diagnostics.call_args_list,
                [
                    mock.call(363),
                    mock.call(511),
                    mock.call(363),
                    mock.call(511),
                    mock.call(363),
                    mock.call(511),
                ],
            )
            self.assertEqual(
                evidence["passive_final"]["task_candidates"],
                [
                    {"tid": 363, "phase": "final"},
                    {"tid": 511, "phase": "final"},
                ],
            )
            self.assertEqual(result, evidence)
            self.assertEqual(evidence["status"], "passive-pending")
            self.assertEqual(
                evidence["pending_reason"],
                "armed-map has 2 unresolved tasks; continuing authenticated "
                "natural drain without broad wake",
            )
            self.assertNotIn("error", evidence)
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_multi_task_diagnostic_errors_are_retained_without_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )

            def diagnostic(tid):
                return {
                    "tid": tid,
                    "diagnostic_error": f"cannot read /proc/{tid}/syscall",
                }

            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[self._armed_snapshot(511, 363)] * 32,
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=diagnostic,
            ), mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                result = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 2
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-02.json").read_text(
                    encoding="utf-8"
                )
            )
            expected = [
                {
                    "tid": 363,
                    "diagnostic_error": "cannot read /proc/363/syscall",
                },
                {
                    "tid": 511,
                    "diagnostic_error": "cannot read /proc/511/syscall",
                },
            ]
            self.assertEqual(evidence["initial_task_candidates"], expected)
            self.assertEqual(evidence["passive_task_candidates"], expected)
            self.assertEqual(
                evidence["passive_final"]["task_candidates"], expected
            )
            self.assertEqual(result, evidence)
            self.assertEqual(evidence["status"], "passive-pending")
            self.assertEqual(
                evidence["pending_reason"],
                "armed-map has 2 unresolved tasks; continuing authenticated "
                "natural drain without broad wake",
            )
            self.assertNotIn("error", evidence)
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_passive_multi_task_observation_allows_natural_clear(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            snapshots = mock.Mock(
                side_effect=[
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365),
                    self._armed_snapshot(),
                ]
            )

            def diagnostic(tid):
                return {
                    **self._armed_task_diagnostic(
                        tid=tid, start_ticks=1000 + tid
                    ),
                    "label": f"task-{tid}",
                }

            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=diagnostic,
            ), mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ) as sleep, mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(evidence["status"], "natural")
            self.assertEqual(evidence["natural_tids"], [1, 365])
            self.assertEqual(
                evidence["passive_policy"],
                {
                    "timeout_sec": 3.0,
                    "poll_interval_sec": 0.1,
                    "max_samples": 30,
                },
            )
            self.assertEqual(
                [
                    {
                        key: row[key]
                        for key in ("sample", "elapsed_ms", "armed_tids")
                    }
                    for row in evidence["passive_poll"]
                ],
                [
                    {"sample": 1, "elapsed_ms": 100, "armed_tids": [1, 365]},
                    {"sample": 2, "elapsed_ms": 200, "armed_tids": [365]},
                    {"sample": 3, "elapsed_ms": 300, "armed_tids": []},
                ],
            )
            self.assertNotIn("task_candidates", evidence["passive_poll"][0])
            self.assertEqual(
                evidence["passive_poll"][1]["task_candidates"],
                [diagnostic(365)],
            )
            self.assertEqual(
                evidence["passive_poll"][2]["task_candidates"], []
            )
            self.assertEqual(evidence["passive_final"]["armed_count"], 0)
            self.assertEqual(evidence["passive_final"]["armed_tids"], [])
            self.assertEqual(evidence["passive_final"]["task_candidates"], [])
            self.assertNotIn("pending_reason", evidence)
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            self.assertEqual(snapshots.call_count, 5)
            self.assertEqual(sleep.call_count, 4)
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_non_passive_drain_evidence_forbids_pending_reason(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            proof = self._task_identity()

            def inject_invalid_reason(**kwargs):
                evidence = kwargs["evidence"]
                evidence["status"] = "natural"
                evidence["pending_reason"] = "must not be present"
                return evidence

            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[self._armed_snapshot(363), self._armed_snapshot()],
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                return_value={"tid": 363},
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=proof
            ), mock.patch.object(
                runner,
                "_nudge_journald_stop_task_work",
                side_effect=inject_invalid_reason,
            ), mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "non-passive drain evidence carries pending_reason",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 9
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-09.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(
                evidence["error"],
                "non-passive drain evidence carries pending_reason",
            )

    def test_passive_multi_task_observation_keeps_unknown_singleton_read_only(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            initial = self._armed_snapshot(365, 1)
            single = self._armed_snapshot(365)
            snapshots = mock.Mock(
                side_effect=[initial, initial, single] + [single] * 29
            )

            def proof(tid):
                self.assertEqual(snapshots.call_count, 32)
                raise suite.NoDropDrainPending("not proven journald")

            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=lambda tid: self._armed_task_diagnostic(
                    tid=tid, start_ticks=1000 + tid
                ),
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", side_effect=proof
            ) as journald_proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                result = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 2
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-02.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(evidence["passive_poll"]), 30)
            self.assertEqual(evidence["passive_poll"][0]["armed_tids"], [365])
            self.assertEqual(
                evidence["passive_poll"][0]["task_candidates"],
                [
                    self._armed_task_diagnostic(
                        tid=365, start_ticks=1365
                    )
                ],
            )
            self.assertEqual(evidence["passive_final"]["armed_tids"], [365])
            self.assertEqual(
                evidence["passive_final"]["task_candidates"],
                [
                    self._armed_task_diagnostic(
                        tid=365, start_ticks=1365
                    )
                ],
            )
            self.assertEqual(evidence["natural_tids"], [1])
            self.assertEqual(result, evidence)
            self.assertEqual(evidence["status"], "passive-pending")
            self.assertEqual(
                evidence["pending_reason"],
                "armed-map has 1 unresolved tasks; continuing authenticated "
                "natural drain without broad wake",
            )
            self.assertEqual(
                evidence["task_authentication_error"],
                "not proven journald",
            )
            self.assertNotIn("error", evidence)
            self.assertEqual(evidence["wake_sequence"], [])
            journald_proof.assert_called_once_with(365)
            socket_factory.assert_not_called()

    def test_passive_multi_to_reused_journald_tid_rejects_without_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            initial = self._armed_snapshot(365, 1)
            single = self._armed_snapshot(365)
            snapshots = mock.Mock(
                side_effect=[initial, initial, single] + [single] * 29
            )
            other = self._armed_task_diagnostic(tid=1, start_ticks=1001)
            old = self._armed_task_diagnostic(tid=365, start_ticks=1365)
            new = self._armed_task_diagnostic(
                tid=365,
                start_ticks=12345,
                comm=suite.JOURNALD_COMM,
                exe=suite.JOURNALD_EXE,
                exe_dev=2049,
                exe_ino=991,
            )
            diagnostics = mock.Mock(
                side_effect=[
                    other,
                    old,
                    dict(other),
                    dict(old),
                    new,
                ]
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner, "_read_armed_task_diagnostics", diagnostics
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                return_value=self._task_identity(365),
            ) as journald_proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "unresolved singleton task identity changed during passive observation",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 2
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-02.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(evidence["wake_sequence"], [])
            journald_proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_passive_multi_task_observation_wakes_authenticated_journald_singleton(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            initial = self._armed_snapshot(365, 1)
            single = self._armed_snapshot(365)
            empty = self._armed_snapshot()
            snapshots = mock.Mock(
                side_effect=[initial, initial]
                + [single] * 30
                + [single, empty, empty]
            )
            proof = self._task_identity(365)
            stable_identity = {
                key: proof[key]
                for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
            } | {"exe": suite.JOURNALD_EXE}
            socket_context = mock.MagicMock()
            wake = socket_context.__enter__.return_value
            wake.sendto.return_value = 0
            stop_proof = self._stop_wait_proof()
            monotonic_values = self._passive_monotonic() + [3.1, 3.2]

            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=lambda tid: (
                    self._armed_task_diagnostic(
                        tid=365,
                        start_ticks=12345,
                        comm=suite.JOURNALD_COMM,
                        exe=suite.JOURNALD_EXE,
                        exe_dev=2049,
                        exe_ino=991,
                    )
                    if tid == 365
                    else self._armed_task_diagnostic(
                        tid=tid, start_ticks=1000 + tid
                    )
                ),
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ) as journald_proof, mock.patch.object(
                runner,
                "_wait_collector_stop_wait_proof",
                side_effect=[stop_proof, dict(stop_proof)],
            ), mock.patch.object(
                runner, "_wait_journald_rearm_proof", return_value=proof
            ), mock.patch.object(
                runner,
                "_wait_collector_log_baseline",
                return_value=mock.sentinel.log_baseline,
            ), mock.patch.object(
                runner,
                "_wait_collector_stop_queue_proof",
                return_value=self._stop_queue_proof(),
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=stable_identity
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time, "monotonic", side_effect=monotonic_values
            ):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 1
                )

            self.assertEqual(evidence["status"], "two-stage-woken")
            self.assertEqual(evidence["natural_tids"], [1])
            self.assertEqual(len(evidence["passive_poll"]), 30)
            self.assertEqual(evidence["passive_final"]["armed_tids"], [365])
            self.assertNotIn("task_authentication_error", evidence)
            self.assertEqual(
                [item["phase"] for item in evidence["wake_sequence"]],
                ["armed-marker", "post-stop-task-work"],
            )
            self.assertEqual(socket_factory.call_count, 2)
            self.assertEqual(
                wake.sendto.call_args_list,
                [
                    mock.call(b"", str(suite.JOURNALD_NATIVE_SOCKET)),
                    mock.call(b"", str(suite.JOURNALD_NATIVE_SOCKET)),
                ],
            )
            self.assertEqual(journald_proof.call_count, 3)

    def test_passive_multi_task_timeout_rejects_after_thirty_polls(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            snapshot = self._armed_snapshot(365, 1)
            snapshots = mock.Mock(side_effect=[snapshot] * 32)
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=lambda tid: {"tid": tid},
            ), mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ) as sleep, mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                result = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 3
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-03.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                evidence["passive_policy"],
                {
                    "timeout_sec": 3.0,
                    "poll_interval_sec": 0.1,
                    "max_samples": 30,
                },
            )
            self.assertEqual(len(evidence["passive_poll"]), 30)
            self.assertEqual(
                [row["sample"] for row in evidence["passive_poll"]],
                list(range(1, 31)),
            )
            self.assertEqual(
                [row["elapsed_ms"] for row in evidence["passive_poll"]],
                list(range(100, 3001, 100)),
            )
            self.assertTrue(
                all(
                    row["armed_tids"] == [1, 365]
                    for row in evidence["passive_poll"]
                )
            )
            self.assertEqual(evidence["passive_final"]["armed_tids"], [1, 365])
            self.assertEqual(result, evidence)
            self.assertEqual(evidence["status"], "passive-pending")
            self.assertEqual(
                evidence["pending_reason"],
                "armed-map has 2 unresolved tasks; continuing authenticated "
                "natural drain without broad wake",
            )
            self.assertNotIn("error", evidence)
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            self.assertEqual(snapshots.call_count, 32)
            self.assertEqual(sleep.call_count, 31)
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_passive_observation_rejects_when_no_in_budget_sample_completes(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            multi = self._armed_snapshot(365, 1)
            snapshots = mock.Mock(
                side_effect=[multi, multi, self._armed_snapshot()]
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=lambda tid: {"tid": tid},
            ), mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ) as sleep, mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=[0.0, 0.0, 2.9, 3.01],
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "passive observation produced no completed in-budget sample",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 7
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-07.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["passive_poll"], [])
            self.assertEqual(evidence["natural_tids"], [])
            self.assertNotIn("passive_final", evidence)
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(
                evidence["error"],
                "passive observation produced no completed in-budget sample",
            )
            self.assertNotIn("pending_reason", evidence)
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            self.assertEqual(snapshots.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_passive_multi_task_observation_rejects_drift_or_growth_immediately(self):
        cases = (
            (
                "identity-before",
                [
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365, 1, map_id=52),
                ],
                "identity changed before passive observation",
                2,
                0,
            ),
            (
                "identity-during",
                [
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(365, 1, btf_id=9),
                ],
                "identity changed during passive multi-task observation",
                3,
                4,
            ),
            (
                "task-set-growth",
                [
                    self._armed_snapshot(511, 365, 1),
                    self._armed_snapshot(365, 1),
                    self._armed_snapshot(511, 365, 1),
                ],
                "task set grew during passive multi-task observation",
                3,
                4,
            ),
        )
        for label, sequence, message, snapshot_count, monotonic_count in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                case_dir = Path(temp)
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                snapshots = mock.Mock(side_effect=sequence)
                with mock.patch.object(
                    runner, "_snapshot_nodrop_armed", snapshots
                ), mock.patch.object(
                    runner,
                    "_read_armed_task_diagnostics",
                    side_effect=lambda tid: {"tid": tid},
                ), mock.patch.object(
                    runner, "_read_journald_wait_proof"
                ) as proof, mock.patch.object(
                    suite.socket, "socket"
                ) as socket_factory, mock.patch.object(
                    suite.time, "sleep"
                ), mock.patch.object(
                    suite.time,
                    "monotonic",
                    side_effect=self._passive_monotonic(),
                ) as monotonic, self.assertRaisesRegex(
                    suite.NoDropDrainPending, message
                ):
                    runner._resolve_nodrop_stop_pending(
                        7001, 111, case_dir, 4
                    )

                evidence = json.loads(
                    (case_dir / "nodrop-drain-04.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(snapshots.call_count, snapshot_count)
                self.assertEqual(monotonic.call_count, monotonic_count)
                self.assertEqual(evidence["status"], "rejected")
                self.assertIn(message, evidence["error"])
                self.assertEqual(evidence["wake_bytes"], 0)
                self.assertEqual(evidence["wake_sequence"], [])
                self.assertEqual(evidence.get("passive_poll", []), [])
                proof.assert_not_called()
                socket_factory.assert_not_called()

    def test_udevd_singleton_uses_read_only_passive_pending(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            snapshot = self._armed_snapshot(426)
            snapshots = mock.Mock(side_effect=[snapshot] * 32)
            proof_error = (
                "armed task comm 'systemd-udevd' is not journald"
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                return_value=self._armed_task_diagnostic(),
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=[
                    suite.NoDropDrainPending(proof_error),
                    self._task_identity(426),
                ],
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ) as sleep, mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                result = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 5
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-05.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(result, evidence)
            self.assertEqual(snapshots.call_count, 32)
            self.assertEqual(sleep.call_count, 31)
            self.assertEqual(sleep.call_args_list[0], mock.call(0.25))
            self.assertEqual(
                evidence["passive_policy"],
                {
                    "timeout_sec": 3.0,
                    "poll_interval_sec": 0.1,
                    "max_samples": 30,
                },
            )
            self.assertEqual(len(evidence["passive_poll"]), 30)
            self.assertEqual(evidence["passive_final"]["armed_tids"], [426])
            self.assertEqual(evidence["status"], "passive-pending")
            self.assertEqual(
                evidence["pending_reason"],
                "armed-map has 1 unresolved tasks; continuing authenticated "
                "natural drain without broad wake",
            )
            self.assertEqual(
                evidence["task_pre_authentication_error"], proof_error
            )
            self.assertEqual(
                evidence["task_authentication_error"], proof_error
            )
            self.assertNotIn("error", evidence)
            self.assertEqual(evidence["wake_sequence"], [])
            proof.assert_called_once_with(426)
            socket_factory.assert_not_called()

    def test_unsupported_singleton_identity_transition_rejects_without_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            snapshot = self._armed_snapshot(426)
            udevd = self._armed_task_diagnostic()
            journald = self._armed_task_diagnostic(
                comm=suite.JOURNALD_COMM,
                exe=suite.JOURNALD_EXE,
                exe_dev=2049,
                exe_ino=991,
            )
            proof_error = (
                "armed task comm 'systemd-udevd' is not journald"
            )
            diagnostics = mock.Mock(
                side_effect=[udevd, dict(udevd), journald]
            )
            with mock.patch.object(
                runner,
                "_snapshot_nodrop_armed",
                side_effect=[snapshot, snapshot, snapshot],
            ), mock.patch.object(
                runner, "_read_armed_task_diagnostics", diagnostics
            ), mock.patch.object(
                runner,
                "_read_journald_wait_proof",
                side_effect=[
                    suite.NoDropDrainPending(proof_error),
                    self._task_identity(426),
                ],
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "unresolved singleton task identity changed during passive observation",
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 6
                )

            evidence = json.loads(
                (case_dir / "nodrop-drain-06.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(evidence["wake_sequence"], [])
            self.assertNotIn("task_authentication_error", evidence)
            proof.assert_called_once_with(426)
            socket_factory.assert_not_called()

    def test_passive_multi_task_collector_exit_records_explicit_empty_final(self):
        with tempfile.TemporaryDirectory() as temp:
            case_dir = Path(temp)
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            initial = self._armed_snapshot(365, 1)
            snapshots = mock.Mock(
                side_effect=[
                    initial,
                    initial,
                    suite.NoDropDrainPending("armed map disappeared"),
                ]
            )
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", snapshots
            ), mock.patch.object(
                runner,
                "_read_armed_task_diagnostics",
                side_effect=lambda tid: {"tid": tid},
            ), mock.patch.object(
                runner, "_process_start_ticks", return_value=None
            ) as live_start, mock.patch.object(
                runner, "_read_journald_wait_proof"
            ) as proof, mock.patch.object(
                suite.socket, "socket"
            ) as socket_factory, mock.patch.object(
                suite.time, "sleep"
            ), mock.patch.object(
                suite.time,
                "monotonic",
                side_effect=self._passive_monotonic(),
            ):
                evidence = runner._resolve_nodrop_stop_pending(
                    7001, 111, case_dir, 6
                )

            self.assertEqual(evidence["status"], "natural")
            self.assertTrue(evidence["collector_exited"])
            self.assertEqual(evidence["natural_tids"], [1, 365])
            self.assertEqual(
                evidence["passive_policy"],
                {
                    "timeout_sec": 3.0,
                    "poll_interval_sec": 0.1,
                    "max_samples": 30,
                },
            )
            self.assertEqual(evidence["passive_poll"], [])
            self.assertEqual(
                evidence["passive_final"],
                {
                    "map_id": 51,
                    "btf_id": 8,
                    "armed_count": 0,
                    "armed_tids": [],
                    "armed_tids_sha256": hashlib.sha256(b"").hexdigest(),
                    "owner_proof": "bpftool-pids",
                    "task_candidates": [],
                    "snapshot_status": "collector-exited-map-unavailable",
                },
            )
            self.assertEqual(evidence["wake_bytes"], 0)
            self.assertEqual(evidence["wake_sequence"], [])
            live_start.assert_called_once_with(7001)
            proof.assert_not_called()
            socket_factory.assert_not_called()

    def test_pending_drain_rejects_identity_drift_after_wake(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            proof = self._task_identity()
            snapshots = [
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(363),
                self._armed_snapshot(),
            ]
            socket_context = mock.MagicMock()
            socket_context.__enter__.return_value.sendto.return_value = 0
            changed_identity = {
                key: proof[key]
                for key in ("start_ticks", "comm", "exe_dev", "exe_ino")
            } | {"exe": suite.JOURNALD_EXE}
            changed_identity["start_ticks"] = int(proof["start_ticks"]) + 1
            with mock.patch.object(
                runner, "_snapshot_nodrop_armed", side_effect=snapshots
            ), mock.patch.object(
                runner, "_read_journald_wait_proof", return_value=proof
            ), mock.patch.object(
                runner, "_read_task_identity", return_value=changed_identity
            ), mock.patch.object(
                suite.socket, "socket", return_value=socket_context
            ), mock.patch.object(suite.time, "sleep"), self.assertRaisesRegex(
                suite.NoDropDrainPending, "journald task identity changed"
            ):
                runner._resolve_nodrop_stop_pending(
                    7001, 111, Path(temp), 1
                )

    def test_stop_nodrop_bounds_pending_retries_and_never_wakes_after_budget(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state_path = root / "nodrop.state"
            receipt_path = root / "completion.env"
            state_path.write_text(
                "run_id=" + ("a" * 32) + "\n"
                "mode=2\n"
                f"target_uid={suite.NODROP_UID_ALL}\n"
                f"completion_receipt={receipt_path}\n"
                "collector_pid=7001\n"
                "collector_start_ticks=111\n",
                encoding="utf-8",
            )
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            runner.nodrop_ctl = Path("/opt/nodrop_bpf_ctl")
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=0.1)
            runner.out_dir = root
            runner.artifacts = []
            pending = subprocess.CompletedProcess(
                [], suite.NODROP_STOP_PENDING, "pending\n", ""
            )
            with mock.patch.object(
                runner, "_status_json", return_value={}
            ), mock.patch.object(
                runner, "_resolve_nodrop_stop_pending", return_value={}
            ) as resolve, mock.patch.object(
                runner, "_wait_nodrop_collector_completion", return_value=None
            ) as settle, mock.patch.object(
                runner, "_record_artifact", return_value={}
            ), mock.patch.object(
                suite, "run_command", side_effect=[pending, pending, pending]
            ) as run, self.assertRaisesRegex(
                suite.NoDropDrainPending, "bounded retry budget"
            ):
                runner._stop_nodrop(state_path, root / "stats.env", root)

            self.assertEqual(run.call_count, suite.NODROP_STOP_MAX_ATTEMPTS)
            self.assertEqual(resolve.call_count, suite.NODROP_STOP_MAX_ATTEMPTS - 1)
            self.assertEqual(settle.call_count, suite.NODROP_STOP_MAX_ATTEMPTS - 1)
            self.assertEqual(
                [call.args[3] for call in resolve.call_args_list], [1, 2]
            )
            self.assertEqual(
                [call.kwargs["stop_attempt"] for call in settle.call_args_list],
                [1, 2],
            )

    def test_emergency_stop_reuses_full_nodrop_drain_contract(self):
        runner = suite.SysdigComparisonSuite.__new__(
            suite.SysdigComparisonSuite
        )
        state_path = Path("/tmp/state")
        stats_path = Path("/tmp/stats")
        case_dir = Path("/tmp/case")
        with mock.patch.object(
            runner, "_status_json", return_value={"collector_alive": 1}
        ), mock.patch.object(
            runner, "_stop_nodrop", return_value=({}, {})
        ) as stop:
            self.assertTrue(
                runner._emergency_stop_nodrop(
                    state_path, stats_path, case_dir
                )
            )
        stop.assert_called_once_with(state_path, stats_path, case_dir)

        with mock.patch.object(
            runner, "_status_json", return_value={"collector_alive": 0}
        ), mock.patch.object(runner, "_stop_nodrop") as stop:
            self.assertFalse(
                runner._emergency_stop_nodrop(
                    state_path, stats_path, case_dir
                )
            )
        stop.assert_not_called()

    def test_collector_drain_settle_waits_for_zombie_and_disabled_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            receipt = root / "collector-receipt.env"
            receipt.write_text("partial\n", encoding="utf-8")
            collector_log = root / "collector.log"
            collector_log.write_text(
                "nodrop-bpf-drain=admission-closed\n"
                "nodrop-bpf-drain=sys-exit-detached\n",
                encoding="utf-8",
            )
            runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=2.0)
            runner.out_dir = root
            runner.artifacts = []
            final_receipt = {
                field: 0 for field in suite.COMPLETION_NUMERIC_FIELDS
            }
            final_receipt.update(
                {"schema": suite.COMPLETION_SCHEMA, "run_id": "a" * 32, "status": "success"}
            )
            with mock.patch.object(
                runner,
                "_process_identity",
                side_effect=[(111, "S"), (111, "Z")],
            ), mock.patch.object(
                suite,
                "parse_completion_receipt",
                side_effect=[RuntimeError("partial"), final_receipt],
            ), mock.patch.object(suite.time, "sleep"):
                runner._wait_nodrop_collector_completion(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    receipt_path=receipt,
                    run_id="a" * 32,
                    case_dir=root,
                    stop_attempt=1,
                )

            evidence = json.loads(
                (root / "collector.drain-settle.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                evidence["schema"], "nodrop.collector.drain-settle/v2"
            )
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(evidence["collector_pid"], 7001)
            self.assertEqual(evidence["collector_start_ticks"], 111)
            self.assertEqual(evidence["run_id"], "a" * 32)
            self.assertEqual(evidence["stop_attempt"], 1)
            self.assertEqual(evidence["drain_evidence"], "nodrop-drain-01.json")
            self.assertEqual(
                evidence["phase_timeouts_sec"],
                {"armed_pairing": 2.0, "stop_and_receipt": 2.0},
            )
            self.assertEqual(evidence["timeout_phase"], "")
            self.assertEqual(evidence["sys_exit_detached_line"], 2)
            marker_prefix = collector_log.read_bytes()
            self.assertEqual(
                evidence["sys_exit_detached_prefix_bytes"],
                len(marker_prefix),
            )
            self.assertEqual(
                evidence["sys_exit_detached_prefix_sha256"],
                hashlib.sha256(marker_prefix).hexdigest(),
            )
            self.assertEqual(
                [sample["collector_state"] for sample in evidence["samples"]],
                ["S", "Z"],
            )
            self.assertEqual(
                [sample["phase"] for sample in evidence["samples"]],
                ["armed_pairing", "stop_and_receipt"],
            )
            self.assertEqual(
                [sample["sys_exit_detached"] for sample in evidence["samples"]],
                [True, True],
            )
            self.assertEqual(
                set(evidence["samples"][0]),
                {
                    "phase",
                    "elapsed_ms",
                    "phase_elapsed_ms",
                    "collector_state",
                    "receipt_ready",
                    "sys_exit_detached",
                },
            )
            self.assertEqual(
                [entry["role"] for entry in runner.artifacts],
                ["nodrop-drain-settle"],
            )

    def test_collector_drain_settle_resets_budget_after_exact_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            receipt = root / "collector-receipt.env"
            receipt.write_text("partial\n", encoding="utf-8")
            collector_log = root / "collector.log"
            collector_log.write_text(
                "nodrop-bpf-drain=admission-closed\n", encoding="utf-8"
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=1.0)
            runner.out_dir = root
            runner.artifacts = []
            final_receipt = {
                field: 0 for field in suite.COMPLETION_NUMERIC_FIELDS
            }
            final_receipt.update(
                {
                    "schema": suite.COMPLETION_SCHEMA,
                    "run_id": "a" * 32,
                    "status": "success",
                }
            )
            clock = SimpleNamespace(now=0.0)
            identity_calls = 0

            def monotonic():
                return clock.now

            def sleep(duration):
                clock.now += duration

            def process_identity(_pid):
                nonlocal identity_calls
                identity_calls += 1
                if identity_calls == 4:
                    with collector_log.open("a", encoding="utf-8") as stream:
                        stream.write(
                            "nodrop-bpf-drain=sys-exit-detached\n"
                        )
                return (111, "Z" if identity_calls >= 8 else "S")

            def parse_receipt(_path, _run_id):
                if identity_calls >= 8:
                    return final_receipt
                raise RuntimeError("receipt is not complete")

            with mock.patch.object(
                runner, "_process_identity", side_effect=process_identity
            ), mock.patch.object(
                suite,
                "parse_completion_receipt",
                side_effect=parse_receipt,
            ), mock.patch.object(
                suite.time, "monotonic", side_effect=monotonic
            ), mock.patch.object(suite.time, "sleep", side_effect=sleep):
                runner._wait_nodrop_collector_completion(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    receipt_path=receipt,
                    run_id="a" * 32,
                    case_dir=root,
                    stop_attempt=1,
                )

            evidence = json.loads(
                (root / "collector.drain-settle.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(evidence["elapsed_ms"], 1500)
            self.assertEqual(
                evidence["phase_elapsed_ms"],
                {"armed_pairing": 750, "stop_and_receipt": 750},
            )
            self.assertGreater(
                evidence["elapsed_ms"],
                int(evidence["phase_timeouts_sec"]["armed_pairing"] * 1000),
            )
            marker_samples = [
                sample
                for sample in evidence["samples"]
                if sample["phase"] == "armed_pairing"
                and sample["sys_exit_detached"]
            ]
            self.assertEqual(len(marker_samples), 1)
            self.assertEqual(marker_samples[0]["phase_elapsed_ms"], 750)
            self.assertEqual(
                evidence["samples"][4]["phase"], "stop_and_receipt"
            )
            self.assertEqual(
                evidence["samples"][4]["phase_elapsed_ms"], 0
            )

    def test_collector_drain_settle_times_out_each_phase_independently(self):
        cases = (
            (
                "armed",
                "nodrop-bpf-drain=sys-exit-detached-not-exact\n",
                "armed_pairing",
                0,
            ),
            (
                "stop",
                "nodrop-bpf-drain=sys-exit-detached\n",
                "stop_and_receipt",
                1,
            ),
        )
        for label, log_text, expected_phase, expected_line in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                receipt = root / "collector-receipt.env"
                receipt.write_text("partial\n", encoding="utf-8")
                (root / "collector.log").write_text(
                    log_text, encoding="utf-8"
                )
                runner = suite.SysdigComparisonSuite.__new__(
                    suite.SysdigComparisonSuite
                )
                runner.args = SimpleNamespace(nodrop_stop_timeout_sec=0.5)
                runner.out_dir = root
                runner.artifacts = []
                clock = SimpleNamespace(now=0.0)

                def monotonic():
                    return clock.now

                def sleep(duration):
                    clock.now += duration

                with mock.patch.object(
                    runner, "_process_identity", return_value=(111, "D")
                ), mock.patch.object(
                    suite,
                    "parse_completion_receipt",
                    side_effect=RuntimeError("partial"),
                ), mock.patch.object(
                    suite.time, "monotonic", side_effect=monotonic
                ), mock.patch.object(
                    suite.time, "sleep", side_effect=sleep
                ), self.assertRaisesRegex(
                    suite.NoDropDrainPending, "absolute timeout"
                ):
                    runner._wait_nodrop_collector_completion(
                        collector_pid=7001,
                        collector_start_ticks=111,
                        receipt_path=receipt,
                        run_id="a" * 32,
                        case_dir=root,
                        stop_attempt=1,
                    )

                evidence = json.loads(
                    (root / "collector.drain-settle.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(evidence["status"], "timeout")
                self.assertEqual(evidence["timeout_phase"], expected_phase)
                self.assertEqual(
                    evidence["phase_elapsed_ms"][expected_phase], 500
                )
                self.assertEqual(
                    evidence["sys_exit_detached_line"], expected_line
                )
                self.assertTrue(
                    all(
                        sample["phase"] == expected_phase
                        for sample in evidence["samples"]
                        if expected_phase == "armed_pairing"
                    )
                )

    def test_collector_drain_settle_rejects_collector_log_replacement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            receipt = root / "collector-receipt.env"
            receipt.write_text("partial\n", encoding="utf-8")
            collector_log = root / "collector.log"
            collector_log.write_text(
                "nodrop-bpf-drain=admission-closed\n", encoding="utf-8"
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=1.0)
            runner.out_dir = root
            runner.artifacts = []
            clock = SimpleNamespace(now=0.0)
            replaced = False

            def monotonic():
                return clock.now

            def sleep(duration):
                nonlocal replaced
                clock.now += duration
                if not replaced:
                    replacement = root / "collector.log.replacement"
                    replacement.write_text(
                        "nodrop-bpf-drain=admission-closed\n"
                        "nodrop-bpf-drain=sys-exit-detached\n",
                        encoding="utf-8",
                    )
                    os.replace(replacement, collector_log)
                    replaced = True

            with mock.patch.object(
                runner, "_process_identity", return_value=(111, "D")
            ), mock.patch.object(
                suite,
                "parse_completion_receipt",
                side_effect=RuntimeError("partial"),
            ), mock.patch.object(
                suite.time, "monotonic", side_effect=monotonic
            ), mock.patch.object(
                suite.time, "sleep", side_effect=sleep
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending, "collector log was replaced"
            ):
                runner._wait_nodrop_collector_completion(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    receipt_path=receipt,
                    run_id="a" * 32,
                    case_dir=root,
                    stop_attempt=1,
                )

            evidence = json.loads(
                (root / "collector.drain-settle.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(evidence["sys_exit_detached_line"], 0)
            self.assertIn("collector log was replaced", evidence["error"])

    def test_collector_drain_settle_rejects_collector_identity_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            receipt = root / "collector-receipt.env"
            receipt.write_text("partial\n", encoding="utf-8")
            (root / "collector.log").write_text(
                "nodrop-bpf-drain=sys-exit-detached\n", encoding="utf-8"
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=1.0)
            runner.out_dir = root
            runner.artifacts = []
            with mock.patch.object(
                runner,
                "_process_identity",
                side_effect=[(111, "D"), (222, "D")],
            ), mock.patch.object(
                suite,
                "parse_completion_receipt",
                side_effect=RuntimeError("partial"),
            ), mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending,
                "collector PID identity changed during drain settle",
            ):
                runner._wait_nodrop_collector_completion(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    receipt_path=receipt,
                    run_id="a" * 32,
                    case_dir=root,
                    stop_attempt=1,
                )

            evidence = json.loads(
                (root / "collector.drain-settle.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "rejected")
            self.assertEqual(evidence["sys_exit_detached_line"], 1)
            self.assertIn("collector PID identity changed", evidence["error"])

    def test_collector_drain_settle_rejects_late_ready_sample(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            receipt = root / "collector-receipt.env"
            receipt.write_text("complete\n", encoding="utf-8")
            (root / "collector.log").write_text(
                "nodrop-bpf-drain=sys-exit-detached\n", encoding="utf-8"
            )
            runner = suite.SysdigComparisonSuite.__new__(
                suite.SysdigComparisonSuite
            )
            runner.args = SimpleNamespace(nodrop_stop_timeout_sec=1.0)
            runner.out_dir = root
            runner.artifacts = []
            final_receipt = {
                field: 0 for field in suite.COMPLETION_NUMERIC_FIELDS
            }
            final_receipt.update(
                {
                    "schema": suite.COMPLETION_SCHEMA,
                    "run_id": "a" * 32,
                    "status": "success",
                }
            )
            clock = SimpleNamespace(now=0.0)
            identity_calls = 0

            def process_identity(_pid):
                nonlocal identity_calls
                identity_calls += 1
                if identity_calls == 2:
                    clock.now = 1.0
                    return (111, "Z")
                return (111, "D")

            with mock.patch.object(
                runner, "_process_identity", side_effect=process_identity
            ), mock.patch.object(
                suite, "parse_completion_receipt", return_value=final_receipt
            ), mock.patch.object(
                suite.time, "monotonic", side_effect=lambda: clock.now
            ), mock.patch.object(
                suite.time, "sleep"
            ), self.assertRaisesRegex(
                suite.NoDropDrainPending, "at or after its absolute timeout"
            ):
                runner._wait_nodrop_collector_completion(
                    collector_pid=7001,
                    collector_start_ticks=111,
                    receipt_path=receipt,
                    run_id="a" * 32,
                    case_dir=root,
                    stop_attempt=1,
                )

            evidence = json.loads(
                (root / "collector.drain-settle.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(evidence["status"], "timeout")
            self.assertEqual(evidence["timeout_phase"], "stop_and_receipt")
            self.assertEqual(
                evidence["samples"][-1],
                {
                    "phase": "stop_and_receipt",
                    "elapsed_ms": 1000,
                    "phase_elapsed_ms": 1000,
                    "collector_state": "Z",
                    "receipt_ready": True,
                    "sys_exit_detached": True,
                },
            )


class NativeCaptureVerificationTests(unittest.TestCase):
    @staticmethod
    def _runner(root: Path, sysdig_bin: Path) -> suite.SysdigComparisonSuite:
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        runner.out_dir = root
        runner.sysdig_bin = sysdig_bin
        runner.artifacts = []
        return runner

    @staticmethod
    def _fake_sysdig(path: Path) -> None:
        path.write_text(
            "#!/usr/bin/env python3\n"
            "import json\n"
            "import os\n"
            "from pathlib import Path\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['FAKE_SYSDIG_INVOCATIONS'], 'a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps(args) + '\\n')\n"
            "if '-n' in args or '--numevents' in args:\n"
            "    print('first-event shortcut is forbidden', file=sys.stderr)\n"
            "    raise SystemExit(91)\n"
            "if '-r' not in args or '-p' not in args or args[args.index('-p') + 1] != '*':\n"
            "    print('stream-count full-read mode is required', file=sys.stderr)\n"
            "    raise SystemExit(92)\n"
            "capture = Path(args[args.index('-r') + 1])\n"
            "payload = capture.read_bytes()\n"
            "if not payload.endswith(b'EOF\\n'):\n"
            "    print('truncated capture tail', file=sys.stderr)\n"
            "    print('expecting 60 bytes, read 28. Is the file truncated?', file=sys.stderr)\n"
            "    raise SystemExit(0)\n"
            "sys.stdout.write('\\n' * 4)\n",
            encoding="utf-8",
        )
        path.chmod(0o755)

    def test_fsync_covers_capture_and_parent_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            capture = root / "capture.scap"
            capture.write_bytes(b"native capture\n")
            opened = []
            real_open = os.open
            real_fsync = os.fsync

            def tracking_open(path, flags, *args, **kwargs):
                opened.append(Path(path))
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(
                suite.os, "open", side_effect=tracking_open
            ), mock.patch.object(suite.os, "fsync", wraps=real_fsync) as fsync:
                evidence = suite.fsync_capture_and_parent(capture)

            self.assertEqual(opened, [capture, root])
            self.assertEqual(fsync.call_count, 2)
            self.assertEqual(evidence["capture"], "fsync-ok")
            self.assertEqual(evidence["parent"], "fsync-ok")

    def test_full_scap_verification_reads_to_eof_twice_without_numevents(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fake_sysdig = root / "sysdig"
            self._fake_sysdig(fake_sysdig)
            invocation_log = root / "invocations.jsonl"
            case_dir = root / "case"
            case_dir.mkdir()
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"event-one\nevent-two\nEOF\n")
            runner = self._runner(root, fake_sysdig)

            with mock.patch.dict(
                os.environ,
                {"FAKE_SYSDIG_INVOCATIONS": str(invocation_log)},
                clear=False,
            ):
                evidence = runner._verify_native_capture(
                    "sysdig-modern-bpf", [capture], case_dir
                )

            invocations = [
                json.loads(line)
                for line in invocation_log.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(invocations), 2)
            for command in invocations:
                self.assertIn("-r", command)
                self.assertIn("-p", command)
                self.assertEqual(command[command.index("-p") + 1], "*")
                self.assertNotIn("-S", command)
                self.assertNotIn("-n", command)
                self.assertNotIn("--numevents", command)
            self.assertEqual(
                [item["read_mode"] for item in evidence["offline_inspections"]],
                ["stream-count-full-eof", "stream-count-full-eof"],
            )
            self.assertEqual(
                [item["event_count"] for item in evidence["offline_inspections"]],
                [4, 4],
            )
            self.assertEqual(evidence["event_count"], 4)
            self.assertEqual(
                [item["stdout_bytes"] for item in evidence["offline_inspections"]],
                [4, 4],
            )
            self.assertNotIn("stdout", evidence["offline_inspections"][0])

    def test_full_scap_verification_rejects_truncated_tail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fake_sysdig = root / "sysdig"
            self._fake_sysdig(fake_sysdig)
            invocation_log = root / "invocations.jsonl"
            case_dir = root / "case"
            case_dir.mkdir()
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"event-one\nevent-two\ntruncated")
            runner = self._runner(root, fake_sysdig)

            with mock.patch.dict(
                os.environ,
                {"FAKE_SYSDIG_INVOCATIONS": str(invocation_log)},
                clear=False,
            ), self.assertRaisesRegex(RuntimeError, "Is the file truncated"):
                runner._verify_native_capture(
                    "sysdig-kmod", [capture], case_dir
                )
            self.assertTrue(capture.is_file())

    def test_full_scap_verification_rejects_stream_hash_disagreement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "case"
            case_dir.mkdir()
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"native capture\n")
            runner = self._runner(root, root / "sysdig")
            empty_stderr = hashlib.sha256(b"").hexdigest()
            with mock.patch.object(
                suite,
                "run_sysdig_full_parse",
                side_effect=(
                    {
                        "command": ["sysdig", "-r", "capture", "-p", "*"],
                        "returncode": 0,
                        "event_count": 4,
                        "stdout_bytes": 4,
                        "stdout_sha256": "a" * 64,
                        "stderr": "",
                        "stderr_sha256": empty_stderr,
                    },
                    {
                        "command": ["sysdig", "-r", "capture", "-p", "*"],
                        "returncode": 0,
                        "event_count": 4,
                        "stdout_bytes": 4,
                        "stdout_sha256": "b" * 64,
                        "stderr": "",
                        "stderr_sha256": empty_stderr,
                    },
                ),
            ), self.assertRaisesRegex(RuntimeError, "stream hashes disagree"):
                runner._verify_native_capture(
                    "sysdig-modern-bpf", [capture], case_dir
                )
            self.assertTrue(capture.is_file())

    def test_full_scap_verification_rejects_event_count_disagreement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "case"
            case_dir.mkdir()
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"native capture\n")
            runner = self._runner(root, root / "sysdig")

            with mock.patch.object(
                suite,
                "run_sysdig_full_parse",
                side_effect=(
                    {
                        "command": ["sysdig", "-r", "capture", "-p", "*"],
                        "returncode": 0,
                        "event_count": 4,
                        "stdout_bytes": 4,
                        "stdout_sha256": "a" * 64,
                        "stderr": "",
                        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                    },
                    {
                        "command": ["sysdig", "-r", "capture", "-p", "*"],
                        "returncode": 0,
                        "event_count": 5,
                        "stdout_bytes": 5,
                        "stdout_sha256": "b" * 64,
                        "stderr": "",
                        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                    },
                ),
            ), self.assertRaisesRegex(RuntimeError, "event counts disagree"):
                runner._verify_native_capture(
                    "sysdig-modern-bpf", [capture], case_dir
                )
            self.assertTrue(capture.is_file())

    def test_container_plugin_warning_is_not_a_parse_failure(self):
        warning = (
            "Warning: container plugin (libcontainer.so) not found in plugin "
            "directories. Container metadata will not be available.\n"
            "This is expected if you're running sysdig standalone.\n"
        )
        self.assertIsNone(suite.sysdig_offline_parse_failure(0, "", warning))

    def test_fsync_failure_precedes_hash_acceptance_and_keeps_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "case"
            case_dir.mkdir()
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"native capture\n")
            runner = self._runner(root, root / "unused-sysdig")

            with mock.patch.object(
                suite.os, "fsync", side_effect=OSError("simulated sync failure")
            ), mock.patch.object(suite, "sha256_file") as digest, self.assertRaisesRegex(
                RuntimeError, "fsync failed"
            ):
                runner._verify_native_capture(
                    "sysdig-kmod", [capture], case_dir
                )
            digest.assert_not_called()
            self.assertTrue(capture.is_file())


class RawCapacityContractTests(unittest.TestCase):
    @staticmethod
    def _runner(root: Path, *, smoke: bool = False):
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        runner.out_dir = root
        runner.monitor_dir = root
        runner.args = SimpleNamespace(
            smoke=smoke,
            min_free_gb=0.2,
            retain_raw_captures=False,
        )
        runner.artifacts = []
        runner.raw_removals = []
        runner.raw_cleanup_status = suite.RAW_DELETE_PENDING
        runner.cleanup_reserve_path = root / suite.CLEANUP_RESERVE_NAME
        runner.cleanup_reserve_active = False
        runner.cleanup_reserve_events = []
        return runner

    def test_formal_capacity_is_14_gib_before_and_9_gib_after_reserve(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = self._runner(Path(temp))
            self.assertEqual(runner._required_free_gib(), 14.0)
            runner.cleanup_reserve_active = True
            self.assertEqual(runner._required_free_gib(), 9.0)

            smoke = self._runner(Path(temp), smoke=True)
            self.assertEqual(smoke._required_free_gib(), 0.2)

    def test_formal_contract_forbids_retain_raw(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = self._runner(Path(temp))
            runner.args = SimpleNamespace(
                repeats=10,
                min_free_gb=0.2,
                case_retries=0,
                smoke=False,
                performance_vm_name="nodrop-compare-68",
                noise_restore_mode=suite.NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
                retain_raw_captures=True,
            )
            runner.modes = list(suite.MODES)
            runner.workloads = list(suite.WORKLOADS)
            runner.oracle_threads = suite.FORMAL_ORACLE_THREADS
            runner.oracle_events_per_thread = (
                suite.FORMAL_ORACLE_EVENTS_PER_THREAD
            )
            with self.assertRaisesRegex(RuntimeError, "forbids"):
                runner._validate_contract()

    def test_formal_cleanup_reserve_allocate_release_lifecycle(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = self._runner(root)

            def sparse_fallocate(descriptor, offset, length):
                self.assertEqual(offset, 0)
                os.ftruncate(descriptor, length)

            with mock.patch.object(
                suite.os, "posix_fallocate", side_effect=sparse_fallocate
            ) as allocate, mock.patch.object(runner, "_disk_guard") as guard:
                runner._allocate_cleanup_reserve()

            allocate.assert_called_once()
            self.assertEqual(
                allocate.call_args.args[2], suite.FORMAL_CLEANUP_RESERVE_GIB * suite.GIB
            )
            self.assertEqual(
                guard.call_args_list,
                [
                    mock.call("pre-cleanup-reserve"),
                    mock.call("post-cleanup-reserve"),
                ],
            )
            self.assertTrue(runner.cleanup_reserve_active)
            self.assertEqual(
                runner.cleanup_reserve_path.stat().st_size,
                suite.FORMAL_CLEANUP_RESERVE_GIB * suite.GIB,
            )
            self.assertEqual(runner.artifacts, [])

            runner._release_cleanup_reserve("unit-test")
            self.assertFalse(runner.cleanup_reserve_path.exists())
            self.assertFalse(runner.cleanup_reserve_active)
            self.assertEqual(
                [event["action"] for event in runner.cleanup_reserve_events],
                ["allocated", "released"],
            )

    def test_active_reserve_guard_rejects_sparse_placeholder(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = self._runner(root)
            with runner.cleanup_reserve_path.open("wb") as stream:
                stream.truncate(suite.FORMAL_CLEANUP_RESERVE_GIB * suite.GIB)
            runner.cleanup_reserve_active = True
            free = SimpleNamespace(free=100 * suite.GIB)
            with mock.patch.object(
                suite.shutil, "disk_usage", return_value=free
            ), self.assertRaisesRegex(RuntimeError, "not fully allocated"):
                runner._disk_guard("unit-test")

    def test_cleanup_reserve_enospc_failure_removes_partial_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = self._runner(root)
            with mock.patch.object(
                suite.os,
                "posix_fallocate",
                side_effect=OSError(errno.ENOSPC, "no space"),
            ), mock.patch.object(
                runner, "_disk_guard"
            ), self.assertRaisesRegex(RuntimeError, "allocation failed"):
                runner._allocate_cleanup_reserve()
            self.assertFalse(runner.cleanup_reserve_path.exists())
            self.assertFalse(any(root.glob(".cleanup-reserve.tmp-*")))
            self.assertFalse(runner.cleanup_reserve_active)
            self.assertEqual(
                runner.cleanup_reserve_events[-1]["status"], "failed"
            )

    def test_case_exception_releases_reserve_before_failure_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "cases").mkdir()
            runner = self._runner(root)
            runner.args.nodrop_stop_timeout_sec = 1.0
            runner.cleanup_reserve_path.write_bytes(b"reserve")
            runner.cleanup_reserve_active = True
            order = []

            def release(reason):
                order.append(("release", reason))
                runner.cleanup_reserve_path.unlink(missing_ok=True)
                runner.cleanup_reserve_active = False

            def evidence(path, text):
                order.append(("write", Path(path).name))

            with mock.patch.object(
                runner,
                "_disk_guard",
                side_effect=RuntimeError("simulated ENOSPC"),
            ), mock.patch.object(
                runner, "_release_cleanup_reserve", side_effect=release
            ), mock.patch.object(
                runner, "_cleanup_modules", return_value=[]
            ), mock.patch.object(
                runner, "_bpf_inventory", return_value={}
            ), mock.patch.object(
                runner, "_dmesg", return_value=[]
            ), mock.patch.object(suite, "write_text", side_effect=evidence):
                row = runner.execute_case(
                    "warmup", "io_pwrite_6s", "baseline", 0, 1
                )

            self.assertEqual(order[0], ("release", "case-exception"))
            self.assertIn(("write", "failure.txt"), order)
            self.assertEqual(row["status"], "failed")
            self.assertIn("simulated ENOSPC", row["error"])

    def test_verified_raw_removal_is_three_way_consistent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "case"
            case_dir.mkdir(parents=True)
            runner = self._runner(root)
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"sealed native capture\n")
            raw_entry = runner._record_artifact(
                capture, "sysdig-scap", suite.RAW_DELETE_PENDING
            )
            metadata = {
                "path": capture.name,
                "bytes": capture.stat().st_size,
                "sha256": suite.sha256_file(capture),
            }
            verification = {"first": [metadata], "second": [dict(metadata)]}
            verification_path = case_dir / "capture.verification.json"
            suite.write_json_atomic(verification_path, verification)
            runner._record_artifact(
                verification_path, "capture-verification"
            )
            real_fsync_directory = suite.fsync_directory
            real_write_manifest = runner._write_artifact_manifest
            order = []

            def assert_receipt_after_fsync(path):
                self.assertEqual(runner.raw_removals, [])
                order.append(("fsync", capture.exists()))
                real_fsync_directory(path)

            def commit_manifest():
                order.append(
                    (
                        "manifest",
                        raw_entry["retained"],
                        len(runner.raw_removals),
                        capture.exists(),
                    )
                )
                real_write_manifest()

            with mock.patch.object(
                suite,
                "fsync_directory",
                side_effect=assert_receipt_after_fsync,
            ) as directory_sync, mock.patch.object(
                runner,
                "_write_artifact_manifest",
                side_effect=commit_manifest,
            ) as manifest_commit:
                removed = runner._remove_verified_case_raw(
                    [capture], verification, case_dir
                )

            directory_sync.assert_called_once_with(case_dir)
            self.assertEqual(manifest_commit.call_count, 2)
            self.assertEqual(
                order,
                [
                    (
                        "manifest",
                        suite.RAW_DELETE_PENDING,
                        0,
                        True,
                    ),
                    ("fsync", False),
                    (
                        "manifest",
                        suite.RAW_REMOVED,
                        1,
                        False,
                    ),
                ],
            )
            self.assertEqual(removed, {"files": 1, "bytes": metadata["bytes"]})
            self.assertFalse(capture.exists())
            self.assertEqual(raw_entry["retained"], suite.RAW_REMOVED)
            self.assertEqual(len(runner.raw_removals), 1)
            receipt = runner.raw_removals[0]
            self.assertEqual(
                set(receipt),
                {"path", "bytes", "sha256", "status", "verification"},
            )
            self.assertEqual(receipt["status"], suite.RAW_REMOVED)
            self.assertEqual(
                receipt["verification"],
                "cases/case/capture.verification.json",
            )
            verification_identity = (
                metadata["bytes"], metadata["sha256"]
            )
            artifact_identity = (
                raw_entry["bytes"], raw_entry["sha256"]
            )
            removal_identity = (
                receipt["bytes"], receipt["sha256"]
            )
            self.assertEqual(
                verification_identity, artifact_identity
            )
            self.assertEqual(artifact_identity, removal_identity)
            committed = json.loads(
                (root / "artifact_manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(committed["raw_removals"], [receipt])

    def test_failed_case_keeps_native_raw_and_has_no_removal_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case_dir = root / "cases" / "case"
            case_dir.mkdir(parents=True)
            runner = self._runner(root)
            capture = case_dir / "capture.scap"
            capture.write_bytes(b"failed native capture\n")
            entry = runner._record_artifact(
                capture, "sysdig-scap", suite.RAW_DELETE_PENDING
            )
            runner._mark_case_raw_failure("sysdig-kmod", [capture])
            self.assertTrue(capture.is_file())
            self.assertEqual(entry["role"], "sysdig-scap-failure")
            self.assertEqual(entry["retained"], suite.RAW_RETAINED_FAILURE)
            self.assertEqual(runner.raw_removals, [])
            self.assertEqual(
                runner.raw_cleanup_status, suite.RAW_RETAINED_FAILURE
            )

    def test_formal_fail_fast_stops_on_failed_row(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = self._runner(Path(temp))
            with self.assertRaisesRegex(RuntimeError, "first failed case"):
                runner._enforce_formal_fail_fast(
                    {
                        "status": "failed",
                        "case_dir": "cases/first",
                        "error": "simulated failure",
                    }
                )
            runner._enforce_formal_fail_fast({"status": "ok"})

    def test_formal_run_does_not_start_a_second_case_after_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = self._runner(root)
            runner.args.cooldown_sec = 0.0
            runner.args.noise_restore_mode = (
                suite.NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
            )
            runner.args.strict_invariants = True
            runner.rows = []
            runner.oracle_rows = []
            runner.manifest = {}
            runner.noise = mock.Mock()
            runner.noise.defer_restore.return_value = []
            failed_row = {
                "status": "failed",
                "conclusion": "failed",
                "case_dir": "cases/first",
                "error": "first failure",
            }

            def outputs():
                summary = (
                    [{"conclusion": "failed"}] if runner.rows else []
                )
                violations = (
                    [{"rule": "case_completed"}] if runner.rows else []
                )
                return summary, [], violations

            with mock.patch.object(runner, "preflight"), mock.patch.object(
                runner, "_install_signal_handlers"
            ), mock.patch.object(
                runner, "_restore_signal_handlers"
            ), mock.patch.object(
                runner, "_filesystem_settle", return_value={"status": "settled"}
            ), mock.patch.object(
                runner,
                "_schedule",
                return_value=iter(
                    (
                        ("warmup", 0, "io_pwrite_6s", ("baseline",)),
                        ("warmup", 0, "nginx_wrk_6s", ("baseline",)),
                    )
                ),
            ), mock.patch.object(
                runner, "execute_case", return_value=failed_row
            ) as execute, mock.patch.object(
                runner, "_write_manifest"
            ), mock.patch.object(
                runner, "_write_outputs", side_effect=outputs
            ), mock.patch.object(
                suite, "cleanup_cgroup_root", return_value=True
            ), self.assertRaisesRegex(RuntimeError, "first failed case"):
                runner.run()

            execute.assert_called_once()

    def test_smoke_activates_and_live_restores_guest_noise_control(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = self._runner(Path(temp), smoke=True)
            runner.args.cooldown_sec = 0.0
            runner.args.noise_restore_mode = suite.NOISE_RESTORE_MODE_LIVE
            runner.args.strict_invariants = True
            runner.rows = []
            runner.oracle_rows = []
            runner.manifest = {}
            runner.noise = mock.Mock()
            runner.noise.restore.return_value = []

            with mock.patch.object(runner, "preflight"), mock.patch.object(
                runner, "_install_signal_handlers"
            ), mock.patch.object(
                runner, "_restore_signal_handlers"
            ), mock.patch.object(
                runner, "_schedule", return_value=iter(())
            ), mock.patch.object(
                runner, "_write_manifest"
            ), mock.patch.object(
                runner, "_write_outputs", return_value=([], [], [])
            ), mock.patch.object(
                suite, "cleanup_cgroup_root", return_value=True
            ):
                runner.run()

            runner.noise.activate.assert_called_once_with()
            runner.noise.restore.assert_called_once_with()
            runner.noise.defer_restore.assert_not_called()


class RuntimeEvidenceDispositionTests(unittest.TestCase):
    @staticmethod
    def _runner(summary):
        runner = suite.SysdigComparisonSuite.__new__(
            suite.SysdigComparisonSuite
        )
        runner.noise = mock.Mock()
        runner.noise.manifest_summary.return_value = summary
        return runner

    def test_exact_live_restore_is_restored(self):
        runner = self._runner(
            {
                "status": "restored",
                "mode": suite.NOISE_RESTORE_MODE_LIVE,
                "restore_exact": True,
                "handoff_ready": False,
            }
        )
        self.assertEqual(
            runner._runtime_evidence_disposition(), "restored"
        )

    def test_failed_live_restore_is_not_accepted(self):
        runner = self._runner(
            {
                "status": "failed-restore",
                "mode": suite.NOISE_RESTORE_MODE_LIVE,
                "restore_exact": False,
                "handoff_ready": False,
            }
        )
        self.assertEqual(
            runner._runtime_evidence_disposition(), "not-accepted"
        )

    def test_verified_deferred_handoff_is_provisional(self):
        runner = self._runner(
            {
                "status": "handoff-ready",
                "mode": suite.NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "restore_exact": False,
                "handoff_ready": True,
            }
        )
        self.assertEqual(
            runner._runtime_evidence_disposition(),
            "provisional-awaiting-host-revert",
        )

    def test_malformed_or_partial_summary_is_not_accepted(self):
        summaries = (
            None,
            [],
            {},
            {"status": "restored"},
            {
                "status": "restored",
                "mode": suite.NOISE_RESTORE_MODE_LIVE,
                "restore_exact": "true",
            },
            {
                "status": "handoff-ready",
                "mode": suite.NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "handoff_ready": True,
            },
        )
        for summary in summaries:
            with self.subTest(summary=summary):
                runner = self._runner(summary)
                self.assertEqual(
                    runner._runtime_evidence_disposition(), "not-accepted"
                )

    def test_finalization_does_not_claim_failed_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = RawCapacityContractTests._runner(
                Path(temp), smoke=True
            )
            runner.args.cooldown_sec = 0.0
            runner.args.noise_restore_mode = suite.NOISE_RESTORE_MODE_LIVE
            runner.args.strict_invariants = True
            runner.rows = []
            runner.oracle_rows = []
            runner.manifest = {}
            runner.noise = mock.Mock()
            runner.noise.restore.return_value = [
                "Guest timer state was not restored exactly"
            ]
            runner.noise.manifest_summary.return_value = {
                "status": "failed-restore",
                "mode": suite.NOISE_RESTORE_MODE_LIVE,
                "restore_exact": False,
                "handoff_ready": False,
            }

            with mock.patch.object(runner, "preflight"), mock.patch.object(
                runner, "_install_signal_handlers"
            ), mock.patch.object(
                runner, "_restore_signal_handlers"
            ), mock.patch.object(
                runner, "_schedule", return_value=iter(())
            ), mock.patch.object(
                runner, "_write_manifest"
            ), mock.patch.object(
                runner, "_write_outputs", return_value=([], [], [])
            ), mock.patch.object(
                suite, "cleanup_cgroup_root", return_value=True
            ), self.assertRaisesRegex(RuntimeError, "final cleanup failed"):
                runner.run()

            self.assertEqual(runner.manifest["status"], "failed")
            self.assertEqual(
                runner.manifest["cleanup_errors"],
                ["Guest timer state was not restored exactly"],
            )
            self.assertEqual(
                runner.manifest["runtime_evidence_disposition"],
                "not-accepted",
            )
            self.assertFalse(runner.manifest["accepted_baseline_eligible"])


class SummaryContractTests(unittest.TestCase):
    def row(self, mode, run_idx, throughput, latency=100.0, status="ok"):
        return {
            "phase": "measured",
            "suite": suite.SUITE,
            "workload": "nginx_wrk_6s",
            "mode": mode,
            "run_idx": run_idx,
            "status": status,
            "comparability": suite.COMPARABILITY,
            "throughput_metric": "requests_per_sec",
            "throughput_value": throughput,
            "latency_p99_us": latency,
        }

    def test_cv_gate_marks_entire_workload_inconclusive(self):
        rows = []
        for run_idx in range(1, 11):
            rows.append(self.row("baseline", run_idx, 100.0))
            rows.append(self.row("nodrop-global", run_idx, 50.0 if run_idx == 1 else 100.0))
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        self.assertEqual({row["conclusion"] for row in summary}, {"inconclusive"})

    def test_failed_row_is_counted_and_not_replaced(self):
        rows = [self.row("baseline", run_idx, 100.0) for run_idx in range(1, 10)]
        rows.append(self.row("baseline", 10, 0.0, status="failed"))
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        self.assertEqual(summary[0]["attempts"], 10)
        self.assertEqual(summary[0]["runs_ok"], 9)
        self.assertEqual(summary[0]["runs_failed"], 1)
        self.assertEqual(summary[0]["conclusion"], "failed")

    def test_comparisons_include_baseline_and_direct_sysdig_rows(self):
        rows = []
        for run_idx in range(1, 11):
            for mode, throughput in (
                ("baseline", 100.0),
                ("nodrop-global", 90.0),
                ("sysdig-kmod", 85.0),
                ("sysdig-modern-bpf", 88.0),
            ):
                rows.append(self.row(mode, run_idx, throughput))
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        comparisons = suite.build_comparisons(summary)
        self.assertIn("versus-baseline", {row["comparison"] for row in comparisons})
        direct = [
            row for row in comparisons if row["comparison"] == "sysdig-versus-nodrop"
        ]
        self.assertEqual({row["mode"] for row in direct}, {"sysdig-kmod", "sysdig-modern-bpf"})

    def test_contract_headers_and_schemas_are_stable(self):
        self.assertEqual(suite.SCHEMA, "nodrop.benchmark.sysdig-comparison/v1")
        self.assertEqual(
            suite.ARTIFACT_SCHEMA,
            "nodrop.benchmark.sysdig-artifact-manifest/v1",
        )
        self.assertEqual(
            suite.COMPARISON_COLUMNS,
            [
                "comparison",
                "workload",
                "mode",
                "reference_mode",
                "metric",
                "reference_value",
                "current_value",
                "delta",
                "delta_ratio",
                "completeness_value",
                "self_reported_drops",
                "conclusion",
                "notes",
            ],
        )
        self.assertNotIn("tgid", suite.ORACLE_COLUMNS)


class FilesystemSettleContractTests(unittest.TestCase):
    @staticmethod
    def _runner(root: Path, *, smoke: bool) -> suite.SysdigComparisonSuite:
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        runner.args = SimpleNamespace(smoke=smoke)
        runner.out_dir = root
        runner.artifacts = []
        return runner

    @staticmethod
    def _quiet_state() -> dict[str, int]:
        return {
            "dirty_kib": 1,
            "writeback_kib": 0,
            "dirty_writeback_kib": 1,
        }

    def test_formal_suite_settle_matches_attested_v1_contract(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runner = self._runner(root, smoke=False)
            states = [self._quiet_state()] * (suite.FILESYSTEM_QUIET_SAMPLES + 1)
            with mock.patch.object(
                runner, "_dirty_writeback_state", side_effect=states
            ), mock.patch.object(suite.os, "sync"), mock.patch.object(
                suite.time, "sleep"
            ):
                evidence = runner._filesystem_settle()
            self.assertEqual(
                evidence["schema"],
                "nodrop.benchmark.suite-filesystem-settle/v1",
            )
            self.assertEqual(evidence["scope"], "suite")
            self.assertTrue(evidence["required"])
            self.assertTrue(evidence["sync_called"])
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(
                evidence["final"]["consecutive_quiet_samples"],
                suite.FILESYSTEM_QUIET_SAMPLES,
            )

    def test_case_settle_and_smoke_skip_are_explicit(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            formal = self._runner(root, smoke=False)
            case_dir = root / "formal-case"
            case_dir.mkdir()
            states = [self._quiet_state()] * (
                suite.CASE_FILESYSTEM_QUIET_SAMPLES + 1
            )
            with mock.patch.object(
                formal, "_dirty_writeback_state", side_effect=states
            ), mock.patch.object(suite.os, "sync"), mock.patch.object(
                suite.time, "sleep"
            ):
                evidence = formal._case_filesystem_settle(case_dir)
            self.assertEqual(
                evidence["schema"], "nodrop.benchmark.filesystem-settle/v1"
            )
            self.assertEqual(evidence["scope"], "case")
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(formal.artifacts[-1]["role"], "filesystem-settle")

            smoke = self._runner(root, smoke=True)
            smoke_case = root / "smoke-case"
            smoke_case.mkdir()
            skipped = smoke._case_filesystem_settle(smoke_case)
            self.assertFalse(skipped["required"])
            self.assertFalse(skipped["sync_called"])
            self.assertEqual(skipped["status"], "skipped-smoke")

    def test_redis_ready_has_independent_formal_quiet_gate_and_smoke_skip(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            formal = self._runner(root, smoke=False)
            formal_case = root / "redis-formal"
            formal_case.mkdir()
            states = [self._quiet_state()] * (
                suite.CASE_FILESYSTEM_QUIET_SAMPLES + 1
            )
            with mock.patch.object(
                formal, "_dirty_writeback_state", side_effect=states
            ), mock.patch.object(suite.os, "sync"), mock.patch.object(
                suite.time, "sleep"
            ):
                evidence = formal._redis_pre_capture_filesystem_settle(
                    formal_case
                )
            self.assertEqual(
                evidence["schema"],
                "nodrop.benchmark.redis-pre-capture-filesystem-settle/v1",
            )
            self.assertEqual(evidence["scope"], "redis-ready-before-capture")
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(
                formal.artifacts[-1]["role"],
                "redis-pre-capture-filesystem-settle",
            )

            smoke = self._runner(root, smoke=True)
            smoke_case = root / "redis-smoke"
            smoke_case.mkdir()
            skipped = smoke._redis_pre_capture_filesystem_settle(smoke_case)
            self.assertFalse(skipped["required"])
            self.assertFalse(skipped["sync_called"])
            self.assertEqual(skipped["status"], "skipped-smoke")


class ProvisionNetworkRetryTests(unittest.TestCase):
    @staticmethod
    def _retry_prefix() -> str:
        source = (
            TEST_DIR.parent / "lab" / "provision-sysdig-bench.sh"
        ).read_text(encoding="utf-8")
        prefix, separator, _remainder = source.partition("\nverify_bundle()\n")
        if not separator:
            raise AssertionError("cannot locate provision retry helper boundary")
        return prefix

    def _run_retry(self, behavior: str, *, keep_errexit: bool = False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        log_dir = root / "logs"
        log_dir.mkdir()
        counter = root / "counter"
        command = root / "network-command"
        command.write_text(
            f"#!{sys.executable}\n"
            "import os\n"
            "from pathlib import Path\n"
            "import sys\n"
            "counter = Path(os.environ['RETRY_COUNTER'])\n"
            "attempt = int(counter.read_text()) + 1 if counter.exists() else 1\n"
            "counter.write_text(str(attempt))\n"
            "behavior = sys.argv[1]\n"
            "if behavior == 'network-success' and attempt >= 3:\n"
            "    print('download completed')\n"
            "    raise SystemExit(0)\n"
            "if behavior in ('curl-18-success', 'curl-52-success') and attempt >= 3:\n"
            "    print('download completed')\n"
            "    raise SystemExit(0)\n"
            "if behavior in ('network-success', 'network-fail'):\n"
            "    print('Each download failed! status_code: 35; '"
            "          'status_string: SSL connect error', file=sys.stderr)\n"
            "    raise SystemExit(17)\n"
            "if behavior == 'curl-18-success':\n"
            "    print('curl: (18) end of response with 4096 bytes missing', "
            "          file=sys.stderr)\n"
            "    raise SystemExit(18)\n"
            "if behavior == 'curl-52-success':\n"
            "    print('curl: (52) Empty reply from server', file=sys.stderr)\n"
            "    raise SystemExit(52)\n"
            "if behavior == 'http-404':\n"
            "    print('curl: (22) The requested URL returned error: 404', "
            "          file=sys.stderr)\n"
            "    raise SystemExit(22)\n"
            "if behavior == 'certificate-fail':\n"
            "    print('curl: (60) SSL certificate problem: unable to get '"
            "          'local issuer certificate', file=sys.stderr)\n"
            "    raise SystemExit(60)\n"
            "if behavior == 'local-write-fail':\n"
            "    print('curl: (23) Failure writing output to destination', "
            "          file=sys.stderr)\n"
            "    raise SystemExit(23)\n"
            "print('compiler error: unknown type name', file=sys.stderr)\n"
            "raise SystemExit(23)\n",
            encoding="utf-8",
        )
        command.chmod(0o755)
        fakebin = root / "bin"
        fakebin.mkdir()
        sleep = fakebin / "sleep"
        sleep_log = root / "sleep.log"
        sleep.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$1\" >> \"$RETRY_SLEEP_LOG\"\n",
            encoding="utf-8",
        )
        sleep.chmod(0o755)
        if keep_errexit:
            harness = self._retry_prefix() + """
run_network_retry correction-082 "$1" "$2" "$3"
printf 'retry-helper-reached-success\n'
"""
        else:
            harness = self._retry_prefix() + """
set +e
run_network_retry correction-082 "$1" "$2" "$3"
rc=$?
printf 'retry-helper-rc=%d\n' "${rc}"
exit "${rc}"
"""
        result = subprocess.run(
            ["bash", "-c", harness, "retry-harness", log_dir, command, behavior],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={
                **os.environ,
                "PATH": f"{fakebin}:{os.environ['PATH']}",
                "RETRY_COUNTER": str(counter),
                "RETRY_SLEEP_LOG": str(sleep_log),
            },
            check=False,
        )
        attempts = int(counter.read_text(encoding="utf-8"))
        logs = sorted(log_dir.glob("correction-082.attempt-*.log"))
        sleeps = (
            sleep_log.read_text(encoding="utf-8").splitlines()
            if sleep_log.exists()
            else []
        )
        return result, attempts, logs, sleeps

    def test_network_failure_retries_twice_then_succeeds(self):
        result, attempts, logs, sleeps = self._run_retry(
            "network-success", keep_errexit=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("retry-helper-reached-success", result.stdout)
        self.assertEqual(attempts, 3)
        self.assertEqual(sleeps, ["2", "2"])
        self.assertEqual(len(logs), 3)
        self.assertIn("attempt=1/3 retry=yes", logs[0].read_text(encoding="utf-8"))
        self.assertIn("attempt=2/3 retry=yes", logs[1].read_text(encoding="utf-8"))
        self.assertIn("attempt=3/3 result=success", logs[2].read_text(encoding="utf-8"))

    def test_third_network_failure_returns_original_status(self):
        result, attempts, logs, sleeps = self._run_retry("network-fail")
        self.assertEqual(result.returncode, 17)
        self.assertEqual(attempts, 3)
        self.assertEqual(sleeps, ["2", "2"])
        self.assertEqual(len(logs), 3)
        self.assertIn("SSL connect error", logs[2].read_text(encoding="utf-8"))
        self.assertIn("reason=exhausted", logs[2].read_text(encoding="utf-8"))

    def test_direct_curl_transient_codes_use_the_same_retry_boundary(self):
        for behavior in ("curl-18-success", "curl-52-success"):
            with self.subTest(behavior=behavior):
                result, attempts, logs, sleeps = self._run_retry(
                    behavior, keep_errexit=True
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(attempts, 3)
                self.assertEqual(sleeps, ["2", "2"])
                self.assertEqual(len(logs), 3)
                self.assertIn(
                    "attempt=3/3 result=success",
                    logs[2].read_text(encoding="utf-8"),
                )

    def test_non_network_failure_is_not_retried(self):
        result, attempts, logs, sleeps = self._run_retry("compile-fail")
        self.assertEqual(result.returncode, 23)
        self.assertEqual(attempts, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(logs), 1)
        self.assertIn("compiler error", logs[0].read_text(encoding="utf-8"))
        self.assertIn("reason=non-network", logs[0].read_text(encoding="utf-8"))

    def test_permanent_curl_failures_are_not_retried(self):
        for behavior, expected_rc in (
            ("http-404", 22),
            ("certificate-fail", 60),
            ("local-write-fail", 23),
        ):
            with self.subTest(behavior=behavior):
                result, attempts, logs, sleeps = self._run_retry(behavior)
                self.assertEqual(result.returncode, expected_rc)
                self.assertEqual(attempts, 1)
                self.assertEqual(sleeps, [])
                self.assertEqual(len(logs), 1)
                self.assertIn(
                    "reason=non-network", logs[0].read_text(encoding="utf-8")
                )

    def test_provision_script_has_valid_shell_syntax(self):
        result = subprocess.run(
            ["bash", "-n", TEST_DIR.parent / "lab" / "provision-sysdig-bench.sh"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class ProvisionBundleTests(unittest.TestCase):
    def _bundle(self, root: Path, *, kernel: str = "6.8.0-test") -> Path:
        artifacts = {
            "sysdig": (
                b"#!/bin/sh\n"
                b"case \"$1\" in\n"
                b"--version) echo 'sysdig version 0.41.4' ;;\n"
                b"--help) echo '--modern-bpf' ;;\n"
                b"esac\n"
            ),
            "scap.ko": b"module\n",
            "workloads/nginx": b"#!/bin/sh\necho 'nginx/1.21.1' >&2\n",
            "workloads/nginx-html/test.html": b"test\n",
            "workloads/wrk": b"#!/bin/sh\nexit 0\n",
            "workloads/redis-server": (
                b"#!/bin/sh\necho 'Redis server v=6.0.9'\n"
            ),
            "workloads/redis-benchmark": b"#!/bin/sh\nexit 0\n",
            "inputs/musl-1.2.3.tar.gz": b"fixture musl archive\n",
            "inputs/lua-5.4.6.tar.gz": b"fixture Lua archive\n",
        }
        executable = {
            "sysdig",
            "workloads/nginx",
            "workloads/wrk",
            "workloads/redis-server",
            "workloads/redis-benchmark",
        }
        for relative, payload in artifacts.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            if relative in executable:
                path.chmod(0o755)

        def entry(relative: str, *, vermagic: bool = False):
            path = root / relative
            value = {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
            if vermagic:
                value["vermagic"] = f"{kernel} SMP"
                value["version"] = validator.SYSDIG_DRIVER_VERSION
                value["api_version"] = validator.SYSDIG_DRIVER_API_VERSION
                value["schema_version"] = validator.SYSDIG_DRIVER_SCHEMA_VERSION
            return value

        build_archives = {}
        for label, contract in validator.NODROP_BUILD_INPUT_ARCHIVES.items():
            path = root / contract["path"]
            build_archives[label] = {
                **contract,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
        repository = TEST_DIR.parent.parent
        build_recipes = {}
        for label, relative in validator.NODROP_BUILD_INPUT_RECIPES.items():
            path = repository / relative
            build_recipes[label] = {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }

        manifest = {
            "schema": validator.SYSDIG_PROVISION_SCHEMA,
            "version": validator.SYSDIG_VERSION,
            "source_repository": "https://github.com/draios/sysdig.git",
            "source_commit": validator.SYSDIG_COMMIT,
            "modern_bpf_enabled": True,
            "kernel_release": kernel,
            "binary": entry("sysdig"),
            "kmod": entry("scap.ko", vermagic=True),
            "source_dependencies": json.loads(
                json.dumps(validator.SYSDIG_SOURCE_DEPENDENCIES)
            ),
            "nodrop_build_inputs": {
                "schema": validator.NODROP_BUILD_INPUTS_SCHEMA,
                "architecture": validator.NODROP_BUILD_INPUTS_ARCHITECTURE,
                "archives": build_archives,
                "recipes": build_recipes,
            },
            "inputs": {
                label: {"path": path, "sha256": digest, "bytes": 1}
                for label, (path, digest) in validator.SYSDIG_PROVISION_INPUTS.items()
            },
            "workloads": {
                "nginx": entry("workloads/nginx"),
                "nginx_html": entry("workloads/nginx-html/test.html"),
                "wrk": entry("workloads/wrk"),
                "redis_server": entry("workloads/redis-server"),
                "redis_benchmark": entry("workloads/redis-benchmark"),
            },
            "dependencies": {
                "cc": "cc fixture",
                "clang": "clang fixture",
                "cmake": "cmake fixture",
                "make": "make fixture",
                "libc": "libc fixture",
            },
        }
        manifest_path = root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        return manifest_path

    @staticmethod
    def _patched_validator_build_inputs(manifest_path: Path):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        fixture_contract = {
            label: {
                field: archive[field]
                for field in ("path", "version", "url", "sha256")
            }
            for label, archive in manifest["nodrop_build_inputs"][
                "archives"
            ].items()
        }
        return mock.patch.object(
            validator, "NODROP_BUILD_INPUT_ARCHIVES", fixture_contract
        )

    @staticmethod
    def _materialization_evidence(
        manifest_path: Path,
        *,
        run_id: str,
        source_snapshot_sha256: str,
        provision_manifest_sha256: str,
    ) -> dict:
        provision = json.loads(manifest_path.read_text(encoding="utf-8"))
        return {
            "schema": suite.BUILD_DEPENDENCY_MATERIALIZATION_SCHEMA,
            "status": "installed",
            "run_id": run_id,
            "evidence_class": "formal",
            "source_snapshot_sha256": source_snapshot_sha256,
            "provision_manifest_sha256": provision_manifest_sha256,
            "architecture": validator.NODROP_BUILD_INPUTS_ARCHITECTURE,
            "install_layout": "repository-root",
            "inputs": {
                label: {
                    "sha256": archive["sha256"],
                    "bytes": archive["bytes"],
                }
                for label, archive in provision["nodrop_build_inputs"][
                    "archives"
                ].items()
            },
            "recipes": provision["nodrop_build_inputs"]["recipes"],
            "outputs": {
                "musl": {
                    "tree_sha256": "1" * 64,
                    "file_count": 10,
                    "bytes": 1000,
                    "libc_a_sha256": "2" * 64,
                },
                "lua": {
                    "tree_sha256": "3" * 64,
                    "file_count": 20,
                    "bytes": 2000,
                    "lua_h_sha256": "4" * 64,
                    "lapi_c_sha256": "5" * 64,
                    "linit_c_sha256": "6" * 64,
                },
                "musl_specs_sha256": "7" * 64,
            },
        }

    @staticmethod
    def _materialization_runner(
        root: Path, manifest_path: Path
    ) -> suite.SysdigComparisonSuite:
        runner = suite.SysdigComparisonSuite.__new__(suite.SysdigComparisonSuite)
        runner.args = SimpleNamespace(
            smoke=False,
            python_executable=sys.executable,
        )
        runner.repo = TEST_DIR.parent.parent
        runner.sysdig_artifact_manifest = manifest_path
        runner.out_dir = root / "results"
        runner.out_dir.mkdir()
        runner.artifacts = []
        return runner

    def test_workload_bundle_is_hash_locked_and_exact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self._bundle(root)
            with self._patched_validator_build_inputs(manifest):
                value = validator.validate_sysdig_provision_bundle(
                    manifest, expected_kernel="6.8.0-test"
                )
            self.assertTrue(value["modern_bpf_enabled"])
            self.assertEqual(
                value["source_dependencies"], validator.SYSDIG_SOURCE_DEPENDENCIES
            )
            self.assertEqual(
                set(value["nodrop_build_inputs"]["archives"]),
                {"musl", "lua"},
            )
            self.assertEqual(
                set(value["nodrop_build_inputs"]["recipes"]),
                {"getmusl", "getlua", "materializer"},
            )
            self.assertEqual(
                value["kmod"]["version"], validator.SYSDIG_DRIVER_VERSION
            )
            self.assertEqual(
                value["kmod"]["api_version"], validator.SYSDIG_DRIVER_API_VERSION
            )
            self.assertEqual(
                value["kmod"]["schema_version"],
                validator.SYSDIG_DRIVER_SCHEMA_VERSION,
            )
            wrk = root / "workloads/wrk"
            original = wrk.read_bytes()
            wrk.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with self._patched_validator_build_inputs(
                manifest
            ), self.assertRaisesRegex(validator.ValidationError, "digest"):
                validator.validate_sysdig_provision_bundle(manifest)

    def test_workload_bundle_rejects_extra_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self._bundle(root)
            (root / "unexpected").write_text("x", encoding="utf-8")
            with self._patched_validator_build_inputs(
                manifest
            ), self.assertRaisesRegex(validator.ValidationError, "file set"):
                validator.validate_sysdig_provision_bundle(manifest)

    def test_operational_provision_validation_rejects_stale_recipes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest_path = self._bundle(root)
            with self._patched_validator_build_inputs(manifest_path):
                validator.validate_sysdig_provision_bundle(
                    manifest_path, require_current_recipes=True
                )
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["nodrop_build_inputs"]["recipes"]["materializer"][
                "sha256"
            ] = "0" * 64
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            with self._patched_validator_build_inputs(manifest_path):
                validator.validate_sysdig_provision_bundle(manifest_path)
            with self._patched_validator_build_inputs(
                manifest_path
            ), self.assertRaisesRegex(
                validator.ValidationError, "does not match current source"
            ):
                validator.validate_sysdig_provision_bundle(
                    manifest_path, require_current_recipes=True
                )

    def test_environment_fingerprint_identity_binds_inputs_and_workloads(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest_path = self._bundle(root)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            identity = suite.provision_fingerprint_identity(manifest, manifest_sha)
            self.assertEqual(
                identity,
                validator.sysdig_provision_fingerprint_identity(
                    manifest, manifest_sha
                ),
            )
            self.assertEqual(identity["manifest_sha256"], manifest_sha)
            self.assertEqual(
                set(identity["input_archive_sha256"]), set(manifest["inputs"])
            )
            self.assertEqual(
                set(identity["workload_sha256"]), set(manifest["workloads"])
            )
            self.assertEqual(
                identity["source_dependencies"], manifest["source_dependencies"]
            )
            self.assertEqual(
                identity["nodrop_build_inputs"],
                manifest["nodrop_build_inputs"],
            )
            self.assertEqual(identity["kmod_version"], validator.SYSDIG_DRIVER_VERSION)
            self.assertEqual(
                identity["kmod_api_version"], validator.SYSDIG_DRIVER_API_VERSION
            )
            self.assertEqual(
                identity["kmod_schema_version"],
                validator.SYSDIG_DRIVER_SCHEMA_VERSION,
            )
            changed = json.loads(json.dumps(manifest))
            changed["workloads"]["wrk"]["sha256"] = "f" * 64
            self.assertNotEqual(
                suite.provision_fingerprint_identity(changed, manifest_sha),
                identity,
            )
            changed = json.loads(json.dumps(manifest))
            changed["source_dependencies"]["driver"]["archive_sha256"] = "e" * 64
            changed_sha = hashlib.sha256(
                json.dumps(changed, sort_keys=True).encode("utf-8")
            ).hexdigest()
            self.assertNotEqual(
                suite.provision_fingerprint_identity(changed, changed_sha),
                identity,
            )
            changed = json.loads(json.dumps(manifest))
            changed["nodrop_build_inputs"]["archives"]["musl"][
                "sha256"
            ] = "c" * 64
            self.assertNotEqual(
                suite.provision_fingerprint_identity(changed, manifest_sha),
                identity,
            )
            changed = json.loads(json.dumps(manifest))
            changed["nodrop_build_inputs"]["recipes"]["materializer"][
                "sha256"
            ] = "b" * 64
            self.assertNotEqual(
                suite.provision_fingerprint_identity(changed, manifest_sha),
                identity,
            )
            changed = json.loads(json.dumps(manifest))
            changed["source_dependencies"]["driver"][
                "compatibility_patch_sha256"
            ] = "d" * 64
            changed_sha = hashlib.sha256(
                json.dumps(changed, sort_keys=True).encode("utf-8")
            ).hexdigest()
            self.assertNotEqual(
                suite.provision_fingerprint_identity(changed, changed_sha),
                identity,
            )

    def test_preflight_accepts_bound_build_dependency_materialization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self._bundle(root / "bundle")
            manifest_sha256 = hashlib.sha256(manifest.read_bytes()).hexdigest()
            source_sha256 = "a" * 64
            run_id = "20260716T200000Z-abcdef0"
            evidence_path = root / "materialization.json"
            evidence = self._materialization_evidence(
                manifest,
                run_id=run_id,
                source_snapshot_sha256=source_sha256,
                provision_manifest_sha256=manifest_sha256,
            )
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            runner = self._materialization_runner(root, manifest)

            with mock.patch.dict(
                os.environ,
                {
                    "NODROP_BPF_RUN_ID": run_id,
                    "NODROP_BPF_BUILD_DEPENDENCY_EVIDENCE": str(evidence_path),
                },
                clear=False,
            ), mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as verify:
                actual = runner._prepare_build_dependency_materialization(
                    provision_manifest_sha256=manifest_sha256,
                    source_snapshot_sha256=source_sha256,
                )

            self.assertEqual(actual, evidence)
            self.assertEqual(
                json.loads(
                    (
                        runner.out_dir
                        / "build-dependency-materialization.json"
                    ).read_text(encoding="utf-8")
                ),
                evidence,
            )
            self.assertEqual(
                runner.artifacts[-1]["role"],
                "build-dependency-materialization",
            )
            command = verify.call_args.args[0]
            self.assertIn("verify-install", command)
            self.assertEqual(
                command[command.index("--evidence") + 1], evidence_path
            )

    def test_preflight_rejects_missing_build_dependency_materialization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self._bundle(root / "bundle")
            runner = self._materialization_runner(root, manifest)
            with mock.patch.dict(
                os.environ,
                {
                    "NODROP_BPF_RUN_ID": "20260716T200000Z-abcdef0",
                    "NODROP_BPF_BUILD_DEPENDENCY_EVIDENCE": "",
                },
                clear=False,
            ), mock.patch.object(suite, "run_command") as verify, self.assertRaisesRegex(
                RuntimeError, "requires build-dependency materialization evidence"
            ):
                runner._prepare_build_dependency_materialization(
                    provision_manifest_sha256="8" * 64,
                    source_snapshot_sha256="9" * 64,
                )
            verify.assert_not_called()

    def test_preflight_rejects_tampered_build_dependency_materialization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = self._bundle(root / "bundle")
            manifest_sha256 = hashlib.sha256(manifest.read_bytes()).hexdigest()
            source_sha256 = "a" * 64
            run_id = "20260716T200000Z-abcdef0"
            evidence_path = root / "materialization.json"
            evidence = self._materialization_evidence(
                manifest,
                run_id=run_id,
                source_snapshot_sha256=source_sha256,
                provision_manifest_sha256="f" * 64,
            )
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            runner = self._materialization_runner(root, manifest)

            with mock.patch.dict(
                os.environ,
                {
                    "NODROP_BPF_RUN_ID": run_id,
                    "NODROP_BPF_BUILD_DEPENDENCY_EVIDENCE": str(evidence_path),
                },
                clear=False,
            ), mock.patch.object(
                suite,
                "run_command",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ), self.assertRaisesRegex(
                RuntimeError, "materialization evidence identity is stale"
            ):
                runner._prepare_build_dependency_materialization(
                    provision_manifest_sha256=manifest_sha256,
                    source_snapshot_sha256=source_sha256,
                )

    def test_source_dependency_and_kmod_metadata_are_exact(self):
        mutations = {
            "libs hash": lambda value: value["source_dependencies"][
                "falcosecurity-libs"
            ].update({"archive_sha256": "0" * 64}),
            "driver repository": lambda value: value["source_dependencies"][
                "driver"
            ].update({"repository": "https://example.invalid/libs"}),
            "driver patch digest": lambda value: value["source_dependencies"][
                "driver"
            ].update({"compatibility_patch_sha256": "0" * 64}),
            "driver patch commit": lambda value: value["source_dependencies"][
                "driver"
            ].update({"compatibility_patch_upstream_commit": "0" * 40}),
            "driver version": lambda value: value["kmod"].update(
                {"version": "unexpected"}
            ),
            "driver API": lambda value: value["kmod"].update(
                {"api_version": "unexpected"}
            ),
            "driver schema": lambda value: value["kmod"].update(
                {"schema_version": "unexpected"}
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                manifest_path = self._bundle(Path(temp))
                value = json.loads(manifest_path.read_text(encoding="utf-8"))
                mutate(value)
                manifest_path.write_text(json.dumps(value), encoding="utf-8")
                with self._patched_validator_build_inputs(
                    manifest_path
                ), self.assertRaisesRegex(
                    validator.ValidationError,
                    "source dependency identity|module metadata",
                ):
                    validator.validate_sysdig_provision_bundle(manifest_path)

    def test_provision_script_pins_build_inputs_and_module_identity(self):
        source = (
            TEST_DIR.parent / "lab" / "provision-sysdig-bench.sh"
        ).read_text(encoding="utf-8")
        expected_fragments = (
            'MANIFEST_SCHEMA="nodrop.benchmark.sysdig-provision/v2"',
            'NODROP_BUILD_INPUTS_SCHEMA="nodrop.benchmark.nodrop-build-inputs/v1"',
            'MUSL_ARCHIVE_URL="https://musl.libc.org/releases/${MUSL_ARCHIVE_NAME}"',
            'MUSL_ARCHIVE_SHA256="7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4"',
            'MUSL_ARCHIVE_BYTES="1058642"',
            'LUA_ARCHIVE_URL="https://www.lua.org/ftp/${LUA_ARCHIVE_NAME}"',
            'LUA_ARCHIVE_SHA256="7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88"',
            'LUA_ARCHIVE_BYTES="363329"',
            'MATERIALIZER_RELATIVE_PATH="scripts/lab/install-nodrop-build-deps.py"',
            'NETWORK_RETRY_ATTEMPTS="3"',
            'NETWORK_RETRY_BACKOFF_SEC="2"',
            'FALCOSECURITY_LIBS_REPOSITORY="https://github.com/falcosecurity/libs"',
            'FALCOSECURITY_LIBS_VERSION="0.21.0"',
            'FALCOSECURITY_LIBS_ARCHIVE_SHA256="9e977001dd42586df42a5dc7e7a948c297124865a233402e44bdec68839d322a"',
            'SYSDIG_DRIVER_VERSION="8.1.0+driver"',
            'SYSDIG_DRIVER_ARCHIVE_SHA256="182e6787bf86249a846a3baeb4dcd31578b76d4a13efa16ce3f44d66b18a77a6"',
            'SYSDIG_DRIVER_PATCH_SHA256="7587b84ad4785cc30bc11ec8540707c4eb29aae48fddcdbf9a13f4c476426b48"',
            'SYSDIG_DRIVER_PATCH_UPSTREAM_COMMIT="eb2c1a3146edd68cac9df7939196594b6c4abb5e"',
            'SYSDIG_DRIVER_PATCH_PREIMAGE_SHA256="9a01a449ef5b4f606093fd46ce4ac1ebc9ce8c787c97da2a90fe56639a9fadb1"',
            'SYSDIG_DRIVER_PATCH_RESULT_SHA256="c8ea4f395af2fd43e993c4c50ccb0f5da289e8d68f7d8e2b1addc6f8bf4c60fe"',
            '-DFALCOSECURITY_LIBS_VERSION="${FALCOSECURITY_LIBS_VERSION}"',
            '-DFALCOSECURITY_LIBS_CHECKSUM="SHA256=${FALCOSECURITY_LIBS_ARCHIVE_SHA256}"',
            '-DDRIVER_VERSION="${SYSDIG_DRIVER_VERSION}"',
            '-DDRIVER_CHECKSUM="SHA256=${SYSDIG_DRIVER_ARCHIVE_SHA256}"',
        )
        for fragment in expected_fragments:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, source)
        self.assertIn(
            'for field in ("vermagic", "version", "api_version", "schema_version"):',
            source,
        )
        for field in ("version", "api_version", "schema_version", "vermagic"):
            with self.subTest(modinfo_field=field):
                self.assertIn(f'modinfo -F {field} "${{kmod_file}}"', source)
        self.assertIn(
            'patch --batch --forward --fuzz=0 -p1 -d "${driver_source_parent}"',
            source,
        )
        self.assertIn('python3 "${MATERIALIZER_PATH}" verify', source)
        self.assertNotIn("--retry-all-errors", source)
        for retry_call in (
            'run_network_retry "${label,,}-archive"',
            'run_network_retry "git-clone"',
            'run_network_retry "cmake-configure"',
            'run_network_retry "cmake-reconfigure"',
            'run_network_retry "cmake-build"',
        ):
            with self.subTest(network_retry=retry_call):
                self.assertIn(retry_call, source)
        self.assertIn(
            'mv -T -- "${network_log_dir}" "${network_evidence_dir}"', source
        )
        self.assertNotIn('rm -rf -- "${network_log_dir}"', source)
        self.assertIn('rm -f -- "${output}" || return 1', source)
        self.assertIn('rm -rf -- "${destination}" || return 1', source)
        self.assertIn('cmake -S "${source}" -B "${build_dir}"', source)
        self.assertIn(
            'driver_build_header="${build_dir}/driver/src/ppm_events_public.h"',
            source,
        )
        self.assertGreaterEqual(
            source.count(
                '"$(sha256_file "${driver_build_header}")" == '
                '"${SYSDIG_DRIVER_PATCH_RESULT_SHA256}"'
            ),
            2,
        )

    def test_provision_verify_accepts_exact_dependency_and_kmod_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kernel = os.uname().release
            bundle = root / "bundle"
            manifest_path = self._bundle(bundle, kernel=kernel)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            fakebin = root / "bin"
            fakebin.mkdir()
            (fakebin / "ldd").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (fakebin / "modinfo").write_text(
                "#!/bin/sh\n"
                "case \"$2\" in\n"
                f"vermagic) echo '{kernel} SMP' ;;\n"
                f"version) echo '{validator.SYSDIG_DRIVER_VERSION}' ;;\n"
                f"api_version) echo '{validator.SYSDIG_DRIVER_API_VERSION}' ;;\n"
                f"schema_version) echo '{validator.SYSDIG_DRIVER_SCHEMA_VERSION}' ;;\n"
                "*) exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            (fakebin / "python3").write_text(
                f"#!{sys.executable}\n"
                "import os\n"
                "import subprocess\n"
                "import sys\n"
                "if (len(sys.argv) > 2 and "
                "sys.argv[1].endswith('install-nodrop-build-deps.py') and "
                "sys.argv[2] == 'verify'):\n"
                "    raise SystemExit(0)\n"
                "if len(sys.argv) < 2 or sys.argv[1] != '-':\n"
                "    os.execv(os.environ['REAL_PYTHON'], "
                "[os.environ['REAL_PYTHON'], *sys.argv[1:]])\n"
                "source = sys.stdin.read()\n"
                "arguments = list(sys.argv[2:])\n"
                "arguments[24] = os.environ['FIXTURE_MUSL_SHA256']\n"
                "arguments[25] = os.environ['FIXTURE_MUSL_BYTES']\n"
                "arguments[29] = os.environ['FIXTURE_LUA_SHA256']\n"
                "arguments[30] = os.environ['FIXTURE_LUA_BYTES']\n"
                "result = subprocess.run(\n"
                "    [os.environ['REAL_PYTHON'], '-', *arguments],\n"
                "    input=source, text=True, check=False,\n"
                ")\n"
                "raise SystemExit(result.returncode)\n",
                encoding="utf-8",
            )
            for command in ("ldd", "modinfo", "python3"):
                (fakebin / command).chmod(0o755)
            musl = manifest["nodrop_build_inputs"]["archives"]["musl"]
            lua = manifest["nodrop_build_inputs"]["archives"]["lua"]
            result = subprocess.run(
                [
                    str(TEST_DIR.parent / "lab" / "provision-sysdig-bench.sh"),
                    "verify",
                    "--bundle",
                    str(bundle),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "PATH": f"{fakebin}:{os.environ['PATH']}",
                    "REAL_PYTHON": sys.executable,
                    "FIXTURE_MUSL_SHA256": musl["sha256"],
                    "FIXTURE_MUSL_BYTES": str(musl["bytes"]),
                    "FIXTURE_LUA_SHA256": lua["sha256"],
                    "FIXTURE_LUA_BYTES": str(lua["bytes"]),
                },
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
