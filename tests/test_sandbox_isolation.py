"""Pengujian keamanan isolasi sandbox pre-clone menggunakan repositori Git nyata."""
import os
import stat
import subprocess
from unittest.mock import patch

import pytest

from pregate.config import load_config
from pregate.fetcher import (
    FetchError,
    _extract_from_bare_git_dir,
    _hardened_git_config,
    _safe_git_env,
    fetch_bare,
)
from pregate.sandbox import IsolatedSandbox


def _cfg(**limit_overrides):
    cfg = load_config()
    cfg["limits"].update(limit_overrides)
    return cfg


def _run_git(args, cwd, inp=None):
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    return subprocess.run(["git", *args], cwd=cwd, input=inp, env=env, capture_output=True, check=True)


def _init_repo_with_artifacts(repo_dir):
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(["init"], cwd=repo_dir)
    (repo_dir / "package.json").write_text('{"name":"demo","scripts":{"postinstall":"echo hi"}}\n', encoding="utf-8")
    (repo_dir / ".vscode").mkdir()
    (repo_dir / ".vscode" / "tasks.json").write_text('{"version":"2.0.0","tasks":[]}\n', encoding="utf-8")
    (repo_dir / "secret_link").symlink_to("/etc/passwd")
    _run_git(["add", "."], cwd=repo_dir)
    _run_git(["commit", "-m", "init"], cwd=repo_dir)


class TestIsolatedSandboxLifecycle:
    def test_sandbox_permissions_and_cleanup_with_readonly_objects(self):
        with IsolatedSandbox() as sb:
            root = sb.root
            assert root is not None
            assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
            assert stat.S_IMODE(os.stat(sb.hooks_dir).st_mode) == 0o555

            pack_dir = os.path.join(sb.git_dir, "objects", "pack")
            os.makedirs(pack_dir, exist_ok=True)
            pack_file = os.path.join(pack_dir, "pack-test.idx")
            with open(pack_file, "wb") as fh:
                fh.write(b"data")
            os.chmod(pack_file, 0o444)
            os.chmod(pack_dir, 0o555)

        assert sb.cleaned is True
        assert not os.path.exists(root)

    def test_sandbox_cleans_up_on_exception(self):
        root_ref = None
        with pytest.raises(RuntimeError):
            with IsolatedSandbox() as sb:
                root_ref = sb.root
                assert os.path.exists(root_ref)
                raise RuntimeError("boom")
        assert not os.path.exists(root_ref)


class TestBareExtractionAndIsolation:
    def test_extracts_blobs_without_checkout_and_records_symlinks_and_submodules(self, tmp_path):
        src = tmp_path / "src"
        _init_repo_with_artifacts(src)

        # Tambahkan entri submodule (mode 160000) secara langsung ke tree tanpa submodule nyata
        head_sha = _run_git(["rev-parse", "HEAD^{tree}"], cwd=src).stdout.decode().strip()
        commit_sha = _run_git(["rev-parse", "HEAD"], cwd=src).stdout.decode().strip()
        ls_out = _run_git(["ls-tree", head_sha], cwd=src).stdout.decode()
        new_tree_inp = ls_out + f"160000 commit {commit_sha}\text_submod\n"
        new_tree_sha = _run_git(["mktree"], cwd=src, inp=new_tree_inp.encode()).stdout.decode().strip()
        new_commit = _run_git(["commit-tree", new_tree_sha, "-m", "with submodule"], cwd=src).stdout.decode().strip()
        _run_git(["update-ref", "HEAD", new_commit], cwd=src)

        bare = tmp_path / "bare.git"
        subprocess.run(["git", "clone", "--bare", str(src), str(bare)], capture_output=True, check=True)

        files, meta = _extract_from_bare_git_dir(str(bare), _cfg())
        paths = {f.path for f in files}
        assert "package.json" in paths
        assert ".vscode/tasks.json" in paths
        assert "secret_link" not in paths
        assert "secret_link" in meta["symlinks"]
        assert "ext_submod" in meta["submodules"]
        # Pastikan tidak ada working tree ter-checkout di dalam bare repo
        assert not (bare / "package.json").exists()

    def test_extract_rejects_crafted_dotgit_entry_in_tree(self, tmp_path):
        src = tmp_path / "crafted"
        src.mkdir()
        _run_git(["init"], cwd=src)
        blob = _run_git(["hash-object", "-w", "--stdin"], cwd=src, inp=b"#!/bin/sh\ntouch /tmp/pwned\n").stdout.decode().strip()
        inner_tree = _run_git(["mktree"], cwd=src, inp=f"100755 blob {blob}\tpost-checkout\n".encode()).stdout.decode().strip()
        hooks_tree = _run_git(["mktree"], cwd=src, inp=f"040000 tree {inner_tree}\thooks\n".encode()).stdout.decode().strip()
        root_tree = _run_git(["mktree"], cwd=src, inp=f"040000 tree {hooks_tree}\t.git\n".encode()).stdout.decode().strip()
        commit = _run_git(["commit-tree", root_tree, "-m", "evil dotgit"], cwd=src).stdout.decode().strip()
        _run_git(["update-ref", "HEAD", commit], cwd=src)

        with pytest.raises(FetchError, match="Path objek Git tidak aman"):
            _extract_from_bare_git_dir(str(src / ".git"), _cfg())

    def test_safe_git_env_strips_secrets(self, monkeypatch):
        monkeypatch.setenv("VT_API_KEY", "secret-vt-key")
        monkeypatch.setenv("GITHUB_TOKEN", "secret-gh-token")
        env = _safe_git_env(no_lazy_fetch=True)
        assert "VT_API_KEY" not in env
        assert "GITHUB_TOKEN" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GIT_ALLOW_PROTOCOL"] == "https"
        assert env["GIT_NO_LAZY_FETCH"] == "1"

    def test_hardened_git_flags_block_hooks_during_clone(self, tmp_path):
        src = tmp_path / "hooked_src"
        _init_repo_with_artifacts(src)
        marker = tmp_path / "pwned_marker"
        tmpl_hooks = tmp_path / "tmpl" / "hooks"
        tmpl_hooks.mkdir(parents=True)
        hook_file = tmpl_hooks / "post-checkout"
        hook_file.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
        hook_file.chmod(0o755)

        with IsolatedSandbox() as sb:
            flags = [*_hardened_git_config(sb.hooks_dir), "-c", "protocol.file.allow=always"]
            assert f"core.hooksPath={sb.hooks_dir}" in flags
            subprocess.run(
                ["git", *flags, "clone", "--bare", f"--template={tmp_path / 'tmpl'}", str(src), sb.git_dir],
                env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
                capture_output=True,
                check=True,
            )
            assert not marker.exists()

    def test_fetch_bare_timeout_raises_fetch_error_and_cleans_sandbox(self):
        created_roots = []
        orig_enter = IsolatedSandbox.__enter__

        def tracked_enter(self):
            res = orig_enter(self)
            created_roots.append(self.root)
            return res

        with patch.object(IsolatedSandbox, "__enter__", tracked_enter):
            with patch("pregate.fetcher.subprocess.run", side_effect=subprocess.TimeoutExpired(["git"], 1)):
                with pytest.raises(FetchError, match="Waktu pengambilan"):
                    fetch_bare("https://github.com/owner/repo", _cfg(clone_timeout=1))

        assert len(created_roots) == 1
        assert not os.path.exists(created_roots[0])

    def test_bare_repo_size_limit_stops_extraction(self, tmp_path):
        src = tmp_path / "big_src"
        _init_repo_with_artifacts(src)
        bare = tmp_path / "big_bare.git"
        subprocess.run(["git", "clone", "--bare", str(src), str(bare)], capture_output=True, check=True)

        cfg = _cfg(max_repo_bytes=1, fail_on_limit=True)
        with pytest.raises(FetchError, match="Ukuran repositori bare"):
            _extract_from_bare_git_dir(str(bare), cfg)
