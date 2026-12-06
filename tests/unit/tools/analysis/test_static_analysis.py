"""Tests for reversecore_mcp.tools.analysis.static_analysis."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestRunStrings:
    """Tests for run_strings."""

    @pytest.mark.asyncio
    async def test_success(self, tmp_path):
        """Run strings on a file."""
        from reversecore_mcp.tools.analysis.static_analysis import run_strings

        test_file = tmp_path / "test.exe"
        test_file.write_bytes(b"MZhello world\x00" * 10)

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = ("hello world\n", 12)
                result = await run_strings(str(test_file))

        assert result.status == "success"

    @pytest.mark.asyncio
    async def test_not_found(self, tmp_path):
        """Handle strings command not found."""
        from reversecore_mcp.tools.analysis.static_analysis import run_strings

        test_file = tmp_path / "test.exe"
        test_file.write_bytes(b"MZ")

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                from reversecore_mcp.core.exceptions import ToolNotFoundError

                mock_exec.side_effect = ToolNotFoundError("strings")
                result = await run_strings(str(test_file))

        assert result.status == "error"


class TestRunBinwalk:
    """Tests for run_binwalk."""

    @pytest.mark.asyncio
    async def test_success(self, tmp_path):
        """Run binwalk on a file."""
        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk

        test_file = tmp_path / "test.bin"
        test_file.write_bytes(b"\x00" * 100)

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = (
                    "DECIMAL       HEXADECIMAL     DESCRIPTION\n0             0x0             Unknown\n",
                    50,
                )
                result = await run_binwalk(str(test_file))

        assert result.status == "success"


class TestScanForVersions:
    """Tests for scan_for_versions."""

    @pytest.mark.asyncio
    async def test_success(self, tmp_path):
        """Scan for version strings."""
        from reversecore_mcp.tools.analysis.static_analysis import scan_for_versions

        test_file = tmp_path / "test.dll"
        test_file.write_bytes(b"MZ")

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = ("1.2.3", 5)
                result = await scan_for_versions(str(test_file))

        assert result.status == "success"


class TestExtractRttiInfo:
    """Tests for extract_rtti_info."""

    @pytest.mark.asyncio
    async def test_success(self, tmp_path):
        """Extract RTTI info."""
        from reversecore_mcp.tools.analysis.static_analysis import extract_rtti_info

        test_file = tmp_path / "test.exe"
        test_file.write_bytes(b"MZ")

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = ('{"classes": []}', 15)
                result = await extract_rtti_info(str(test_file))

        assert result.status == "success"


class TestFormatSize:
    """Tests for _format_size helper."""

    def test_bytes(self):
        from reversecore_mcp.tools.analysis.static_analysis import _format_size

        assert _format_size(0) == "0.0 B"
        assert _format_size(512) == "512.0 B"

    def test_kilobytes(self):
        from reversecore_mcp.tools.analysis.static_analysis import _format_size

        assert _format_size(1024) == "1.0 KB"
        assert _format_size(1536) == "1.5 KB"

    def test_megabytes(self):
        from reversecore_mcp.tools.analysis.static_analysis import _format_size

        assert _format_size(1024 * 1024) == "1.0 MB"

    def test_gigabytes(self):
        from reversecore_mcp.tools.analysis.static_analysis import _format_size

        assert _format_size(1024 * 1024 * 1024) == "1.0 GB"


class TestRunStringsTruncated:
    """Tests for run_strings large output truncation."""

    @pytest.mark.asyncio
    async def test_truncated_output(self, tmp_path):
        from reversecore_mcp.tools.analysis.static_analysis import run_strings

        test_file = tmp_path / "test.exe"
        test_file.write_bytes(b"MZ")

        large_output = "a" * 3000000
        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = (large_output, 3000000)
                result = await run_strings(str(test_file))

        assert result.status == "success"


class TestRunBinwalkExtract:
    """Tests for run_binwalk_extract."""

    @pytest.mark.asyncio
    async def test_success(self, tmp_path):
        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk_extract

        test_file = tmp_path / "test.bin"
        test_file.write_bytes(b"\x00" * 100)

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.return_value = ("extracted: output_dir/", 20)
                result = await run_binwalk_extract(str(test_file))

        assert result.status in ("success", "error")

    @pytest.mark.asyncio
    async def test_binwalk_not_found(self, tmp_path):
        from reversecore_mcp.core.exceptions import ToolNotFoundError
        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk_extract

        test_file = tmp_path / "test.bin"
        test_file.write_bytes(b"\x00" * 100)

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.side_effect = ToolNotFoundError("binwalk")
                result = await run_binwalk_extract(str(test_file))

        assert result.status == "error"

    @pytest.mark.asyncio
    async def test_binwalk_extract_cleans_up_temp_dir_on_error(self, tmp_path):
        """Test that temporary extraction directory is deleted on failure."""
        import os
        import tempfile

        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk_extract

        test_file = tmp_path / "test.bin"
        test_file.write_bytes(b"\x00" * 100)

        created_dir = None
        orig_mkdtemp = tempfile.mkdtemp

        def track_mkdtemp(*args, **kwargs):
            nonlocal created_dir
            d = orig_mkdtemp(*args, **kwargs)
            created_dir = d
            return d

        with patch("tempfile.mkdtemp", side_effect=track_mkdtemp):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
                return_value=test_file,
            ):
                with patch(
                    "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                    side_effect=RuntimeError("Extraction crashed unexpectedly"),
                ):
                    result = await run_binwalk_extract(str(test_file))

        assert result.status == "error"
        assert created_dir is not None
        assert not os.path.exists(created_dir)


class TestScanForVersionsError:
    """Tests for scan_for_versions error paths."""

    @pytest.mark.asyncio
    async def test_not_found(self, tmp_path):
        from reversecore_mcp.core.exceptions import ToolNotFoundError
        from reversecore_mcp.tools.analysis.static_analysis import scan_for_versions

        test_file = tmp_path / "test.dll"
        test_file.write_bytes(b"MZ")

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.side_effect = ToolNotFoundError("strings")
                result = await scan_for_versions(str(test_file))

        assert result.status == "error"


class TestExtractRttiInfoError:
    """Tests for extract_rtti_info error paths."""

    @pytest.mark.asyncio
    async def test_not_found(self, tmp_path):
        from reversecore_mcp.core.exceptions import ToolNotFoundError
        from reversecore_mcp.tools.analysis.static_analysis import extract_rtti_info

        test_file = tmp_path / "test.exe"
        test_file.write_bytes(b"MZ")

        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ):
            with patch(
                "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
                new_callable=AsyncMock,
            ) as mock_exec:
                mock_exec.side_effect = ToolNotFoundError("r2")
                result = await extract_rtti_info(str(test_file))

        assert result.status == "error"


class TestBinwalkFindsFileSystems:
    """run_binwalk must run binwalk's signature scan; extraction must say when a file system was not unpacked."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("opcodes, expect_a", [(False, False), (True, True)])
    async def test_signature_scan_by_default(self, tmp_path, opcodes, expect_a):
        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk

        test_file = tmp_path / "fw.bin"
        test_file.write_bytes(b"\x00" * 100)
        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ), patch(
            "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
            new_callable=AsyncMock,
        ) as mock_exec:
            mock_exec.return_value = ("0  0x0  Squashfs filesystem\n", 30)
            result = await run_binwalk(str(test_file), opcodes=opcodes)

        cmd = mock_exec.call_args.args[0]
        assert ("-A" in cmd) is expect_a
        assert cmd[0] == "binwalk" and cmd[-1] == str(test_file)
        assert result.status == "success"

    @staticmethod
    async def _extract(tmp_path, make_tree, binwalk_out):
        from reversecore_mcp.tools.analysis.static_analysis import run_binwalk_extract

        workspace = tmp_path / "ws"
        workspace.mkdir()
        test_file = workspace / "rootfs.sqfs"
        test_file.write_bytes(b"hsqs" + b"\x00" * 100)
        out_dir = workspace / "out"

        async def fake_exec(cmd, **kwargs):
            if cmd[0] == "binwalk":
                make_tree(out_dir)
                return (binwalk_out, len(binwalk_out))
            return ("data", 4)

        config = MagicMock()
        config.workspace = workspace
        config.binwalk_max_extracted_bytes = 10**9
        config.binwalk_max_extracted_files = 10**6
        with patch(
            "reversecore_mcp.tools.analysis.static_analysis.validate_file_path",
            return_value=test_file,
        ), patch(
            "reversecore_mcp.tools.analysis.static_analysis.get_config", return_value=config
        ), patch(
            "reversecore_mcp.tools.analysis.static_analysis.execute_subprocess_async",
            side_effect=fake_exec,
        ):
            return await run_binwalk_extract(str(test_file), output_dir=str(out_dir))

    SIG = (
        "DECIMAL       HEXADECIMAL     DESCRIPTION\n"
        "-----------------------------------------\n"
        "0             0x0             Squashfs filesystem, little endian, version 4.0, compression:xz\n"
    )

    @pytest.mark.asyncio
    async def test_carved_but_not_unpacked_is_flagged(self, tmp_path):
        def tree(out):
            d = out / "_rootfs.sqfs.extracted"
            d.mkdir(parents=True)
            (d / "0.squashfs").write_bytes(b"hsqs" + b"\x00" * 50)

        result = await self._extract(tmp_path, tree, self.SIG)
        assert result.status == "success"
        assert result.warnings and "did not unpack it" in result.warnings[0]

    @pytest.mark.asyncio
    async def test_unpacked_tree_is_counted_in_full(self, tmp_path):
        from reversecore_mcp.tools.analysis.static_analysis import MAX_EXTRACTED_FILES

        def tree(out):
            root = out / "_rootfs.sqfs.extracted" / "squashfs-root" / "usr" / "bin"
            root.mkdir(parents=True)
            for i in range(MAX_EXTRACTED_FILES + 50):
                (root / f"f{i}").write_bytes(b"x" * (i % 7 + 1))

        result = await self._extract(tmp_path, tree, self.SIG)
        assert result.status == "success"
        assert not result.warnings
        assert result.data["total_files"] == MAX_EXTRACTED_FILES + 50
        assert len(result.data["extracted_files"]) == MAX_EXTRACTED_FILES
        assert result.data["truncated"] is True
