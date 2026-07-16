#!/usr/bin/env python3
"""Focused filesystem-safety tests for privileged monitor output paths."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_HEADER = ROOT / "monitor/src/output_path.h"
MAIN_SOURCE = ROOT / "monitor/src/main.c"
LUA_OUTPUT_SOURCE = ROOT / "monitor/src/lua_output.c"
LUA_FIELD_SOURCE = ROOT / "monitor/src/lua_field.c"


HARNESS = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "output_path.h"

static int fail(void)
{
	printf("errno=%d\n", errno);
	return 1;
}

int main(int argc, char **argv)
{
	struct nod_output_identity identity = {0};
	char path[1024];
	int fd;
	int dir_fd;
	int replacement_fd;

	if(argc != 2) {
		return 2;
	}
	dir_fd = open(NODROP_OUTPUT_STORE_PATH,
		O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if(dir_fd < 0) {
		return fail();
	}
	if(strcmp(argv[1], "create") == 0) {
		fd = nod_output_open_regular_at(dir_fd, "123-456.buf", 0, 1,
					       &identity);
		if(fd < 0) {
			return fail();
		}
		if(write(fd, "ok", 2) != 2 || close(fd) != 0) {
			return fail();
		}
		return 0;
	}
	if(strcmp(argv[1], "reopen") == 0) {
		fd = nod_output_open_regular_at(dir_fd, "123-456.buf", 1, 0,
					       &identity);
		if(fd < 0 || write(fd, "first", 5) != 5 || close(fd) != 0) {
			return fail();
		}
		fd = nod_output_open_regular_at(dir_fd, "123-456.buf", 1, 0,
					       &identity);
		if(fd < 0 || write(fd, "second", 6) != 6 || close(fd) != 0) {
			return fail();
		}
		return 0;
	}
	if(strcmp(argv[1], "replace") == 0) {
		fd = nod_output_open_regular_at(dir_fd, "123-456.buf", 0, 1,
					       &identity);
		if(fd < 0) {
			return fail();
		}
		if(snprintf(path, sizeof(path), "%s/%s", NODROP_OUTPUT_STORE_PATH,
		            "123-456.buf") >= (int)sizeof(path) ||
		   unlink(path) != 0) {
			close(fd);
			return fail();
		}
		replacement_fd = open(path,
			O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if(replacement_fd < 0 || fchown(replacement_fd, 0, 0) != 0 ||
		   fchmod(replacement_fd, 0600) != 0 ||
		   close(replacement_fd) != 0 || close(fd) != 0) {
			return fail();
		}
		fd = nod_output_open_regular_at(dir_fd, "123-456.buf", 0, 1,
					       &identity);
		if(fd >= 0) {
			close(fd);
			return 3;
		}
		return errno == ESTALE ? 0 : fail();
	}
	if(strcmp(argv[1], "unsafe-name") == 0) {
		fd = nod_output_open_regular_at(dir_fd, "../victim", 0, 1,
					       &identity);
		if(fd >= 0) {
			close(fd);
			return 3;
		}
		return errno == EINVAL ? 0 : fail();
	}
	if(strcmp(argv[1], "fifo") == 0) {
		fd = nod_output_open_falco_fifo();
		if(fd < 0) {
			return fail();
		}
		return close(fd) == 0 ? 0 : fail();
	}
	return 2;
}
"""


@unittest.skipUnless(os.geteuid() == 0, "trusted-output tests require root")
class MonitorOutputFilesystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="nodrop-output-path-")
        cls.root = Path(cls.temporary.name)
        cls.store = cls.root / "store"
        cls.fifo = cls.root / "nodrop.fifo"
        cls.source = cls.root / "output_path_harness.c"
        cls.binary = cls.root / "output_path_harness"
        cls.source.write_text(textwrap.dedent(HARNESS), encoding="utf-8")
        compiler = shutil.which("cc")
        if not compiler:
            raise unittest.SkipTest("C compiler is unavailable")
        subprocess.run(
            [
                compiler,
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f'-DNODROP_OUTPUT_STORE_PATH="{cls.store}"',
                f'-DNODROP_FALCO_FIFO_PATH="{cls.fifo}"',
                "-I",
                str(ROOT / "monitor/src"),
                str(cls.source),
                "-o",
                str(cls.binary),
            ],
            check=True,
            text=True,
            capture_output=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def setUp(self) -> None:
        if self.store.is_symlink() or self.store.is_file():
            self.store.unlink()
        elif self.store.exists():
            shutil.rmtree(self.store)
        if self.fifo.is_symlink() or self.fifo.exists():
            self.fifo.unlink()
        self.store.mkdir(mode=0o755)
        os.chown(self.store, 0, 0)
        os.chmod(self.store, 0o755)

    def run_harness(self, operation: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.binary), operation],
            check=False,
            text=True,
            capture_output=True,
        )

    def assert_rejected(self, operation: str) -> None:
        result = self.run_harness(operation)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_new_regular_file_is_root_owned_private_and_regular(self) -> None:
        result = self.run_harness("create")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        output = self.store / "123-456.buf"
        status = output.stat()
        self.assertTrue(stat.S_ISREG(status.st_mode))
        self.assertEqual(status.st_uid, 0)
        self.assertEqual(stat.S_IMODE(status.st_mode), 0o600)
        self.assertEqual(output.read_bytes(), b"ok")

    def test_bound_inode_can_be_reopened_but_not_replaced(self) -> None:
        result = self.run_harness("reopen")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.store / "123-456.buf").read_bytes(), b"firstsecond")

        (self.store / "123-456.buf").unlink()
        result = self.run_harness("replace")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_preoccupied_regular_symlink_and_fifo_are_rejected(self) -> None:
        output = self.store / "123-456.buf"
        output.write_text("occupied", encoding="utf-8")
        self.assert_rejected("create")

        output.unlink()
        output.symlink_to("/etc/passwd")
        self.assert_rejected("create")

        output.unlink()
        os.mkfifo(output, 0o600)
        self.assert_rejected("create")

    def test_store_requires_root_owner_and_sticky_when_world_writable(self) -> None:
        os.chmod(self.store, 0o777)
        self.assert_rejected("create")

        os.chmod(self.store, 0o1777)
        result = self.run_harness("create")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        (self.store / "123-456.buf").unlink()

        os.chmod(self.store, 0o755)
        os.chown(self.store, 65534, 65534)
        self.assert_rejected("create")

    def test_store_directory_symlink_and_unsafe_basename_are_rejected(self) -> None:
        safe = self.root / "safe"
        safe.mkdir(mode=0o755)
        os.chown(safe, 0, 0)
        shutil.rmtree(self.store)
        self.store.symlink_to(safe, target_is_directory=True)
        self.assert_rejected("create")

        self.store.unlink()
        self.store.mkdir(mode=0o755)
        self.assertEqual(self.run_harness("unsafe-name").returncode, 0)

    def test_falco_path_requires_root_owned_private_fifo(self) -> None:
        os.mkfifo(self.fifo, 0o600)
        reader = os.open(self.fifo, os.O_RDONLY | os.O_NONBLOCK)
        try:
            result = self.run_harness("fifo")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        finally:
            os.close(reader)

        self.fifo.unlink()
        self.fifo.write_text("not a fifo", encoding="utf-8")
        self.assert_rejected("fifo")

        self.fifo.unlink()
        self.fifo.symlink_to("/etc/passwd")
        self.assert_rejected("fifo")

    def test_falco_fifo_rejects_untrusted_owner_and_public_permissions(self) -> None:
        os.mkfifo(self.fifo, 0o600)
        reader = os.open(self.fifo, os.O_RDONLY | os.O_NONBLOCK)
        try:
            os.chown(self.fifo, 65534, 65534)
            self.assert_rejected("fifo")
            os.chown(self.fifo, 0, 0)
            os.chmod(self.fifo, 0o622)
            self.assert_rejected("fifo")
        finally:
            os.close(reader)


class MonitorOutputIntegrationTests(unittest.TestCase):
    def test_call_sites_use_fd_validated_helpers(self) -> None:
        header = OUTPUT_HEADER.read_text(encoding="utf-8")
        main = MAIN_SOURCE.read_text(encoding="utf-8")
        lua_output = LUA_OUTPUT_SOURCE.read_text(encoding="utf-8")
        lua_field = LUA_FIELD_SOURCE.read_text(encoding="utf-8")

        for marker in ("O_NOFOLLOW", "openat(", "fstat(", "S_ISREG", "S_ISFIFO"):
            self.assertIn(marker, header)
        self.assertIn("nod_output_bind_regular(output_fd, 0", main)
        self.assertIn('fdopen(output_fd, "ab")', main)
        self.assertNotIn("STORE_PATH", main)
        self.assertNotIn("fopen((const char *)path", main)
        self.assertIn("nod_output_open_regular_at(g_store_dir_fd", lua_output)
        self.assertIn("nod_output_open_falco_fifo()", lua_field)
        self.assertNotIn("open(NODROP_FALCO_FIFO_PATH", lua_field)

    def test_invalid_raw_event_cannot_acknowledge_the_handoff(self) -> None:
        main = MAIN_SOURCE.read_text(encoding="utf-8")
        truncated_header_branch = re.search(
            r"if\(remaining < sizeof\(\*hdr\)\) \{(?P<body>.*?)\n\s*\}",
            main,
            re.DOTALL,
        )
        invalid_event_branch = re.search(
            r"if\(hdr->len > remaining \|\| nod_event_validate\(hdr\) != 0\) "
            r"\{(?P<body>.*?)\n\s*\}",
            main,
            re.DOTALL,
        )
        self.assertIsNotNone(truncated_header_branch)
        self.assertIsNotNone(invalid_event_branch)
        self.assertIn("output_error = EPROTO;", truncated_header_branch.group("body"))
        self.assertIn("output_error = EPROTO;", invalid_event_branch.group("body"))
        self.assertLess(
            main.index("if(remaining < sizeof(*hdr))"),
            main.index("hdr = (struct nod_event_hdr *)ptr"),
        )
        self.assertLess(
            main.index("if(output_error != 0)"),
            main.index("buffer_info->nevents = buffer_info->tail = 0"),
        )


if __name__ == "__main__":
    unittest.main()
