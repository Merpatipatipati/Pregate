"""Pengujian validasi URL, pencegahan command injection/path traversal, dan batasan akuisisi."""
import os
import subprocess
from unittest.mock import patch

import pytest

from pregate.config import load_config
from pregate.fetcher import FetchError, _select, fetch_local, parse_repo_url, safe_clone
from pregate.sandbox import SandboxPathError, ensure_within_root, sanitize_repo_path


def _cfg(**limit_overrides):
    cfg = load_config()
    cfg["limits"].update(limit_overrides)
    return cfg


class TestParseRepoUrl:
    def test_valid_urls(self):
        host, owner, repo, clone_url = parse_repo_url("https://github.com/octocat/Hello-World", ["github.com"])
        assert (host, owner, repo, clone_url) == (
            "github.com", "octocat", "Hello-World", "https://github.com/octocat/Hello-World.git"
        )

        _, owner2, repo2, clone2 = parse_repo_url("https://GitHub.com/user.1/my-repo.git/", ["github.com"])
        assert (owner2, repo2, clone2) == ("user.1", "my-repo", "https://github.com/user.1/my-repo.git")

    @pytest.mark.parametrize("bad_url", [
        "",
        "   ",
        "-oProxyCommand=id",
        "http://github.com/owner/repo",
        "file:///tmp/repo",
        "ssh://git@github.com/owner/repo.git",
        "git://github.com/owner/repo.git",
        "ext::sh -c id% ",
        "https://user:pass@github.com/owner/repo",
        "https://github.com:443/owner/repo",
        "https://github.com/owner/repo?foo=bar",
        "https://github.com/owner/repo#frag",
        "https://github.com/owner/repo/tree/main",
        "https://evil.com/owner/repo",
        "https://github.com.evil.com/owner/repo",
        "https://github.com/owner/repo;id",
        "https://github.com/owner/repo|cat",
        "https://github.com/owner/$(id)",
        "https://github.com/owner/`id`",
        "https://github.com/owner/repo\nid",
        "https://github.com/../repo",
        "https://github.com/owner/-bad",
    ])
    def test_rejects_malicious_or_invalid_urls(self, bad_url):
        with pytest.raises(FetchError):
            parse_repo_url(bad_url, ["github.com"])


class TestPathGuards:
    @pytest.mark.parametrize("ok_path", [
        "README.md",
        ".vscode/tasks.json",
        ".github/workflows/ci.yml",
        ".gitignore",
        ".gitmodules",
        ".githooks/pre-commit",
        "src/app/index.js",
    ])
    def test_allows_legitimate_repo_paths(self, ok_path):
        assert sanitize_repo_path(ok_path) == ok_path

    @pytest.mark.parametrize("bad_path", [
        "",
        "/etc/passwd",
        "../etc/passwd",
        "src/../../etc/passwd",
        "src/./index.js",
        "src//index.js",
        "src\\index.js",
        "C:evil.txt",
        "file\x00.txt",
        "file\n.txt",
        ".git/hooks/post-checkout",
        ".GIT/config",
        "sub/.git/HEAD",
    ])
    def test_rejects_traversal_and_dotgit_paths(self, bad_path):
        with pytest.raises(SandboxPathError):
            sanitize_repo_path(bad_path)

    def test_ensure_within_root_blocks_symlink_escape(self, tmp_path):
        outside = tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        root = tmp_path / "repo"
        root.mkdir()
        link = root / "leak.txt"
        os.symlink(outside, link)

        with pytest.raises(SandboxPathError):
            ensure_within_root(str(root), str(link))


class TestFetchLocalAndLimits:
    def test_fetch_local_skips_symlinks_and_dotgit(self, tmp_path):
        outside = tmp_path / "outside.txt"
        outside.write_text("TOP_SECRET", encoding="utf-8")

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        (repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (repo / "index.js").write_text("console.log('ok');\n", encoding="utf-8")
        os.symlink(outside, repo / "link_file.txt")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "hidden.txt").write_text("nope", encoding="utf-8")
        os.symlink(outside_dir, repo / "link_dir")

        files, meta = fetch_local(str(repo), _cfg())
        paths = [f.path for f in files]
        assert paths == ["index.js"]
        assert "link_file.txt" in meta["symlinks"]
        assert "link_dir" in meta["symlinks"]

    def test_limits_stop_tool_by_default(self):
        cfg = _cfg(max_files=2, max_total_bytes=100, fail_on_limit=True)
        entries = [
            {"path": "a.txt", "mode": "100644", "size": 10, "sha": "1"},
            {"path": "b.txt", "mode": "100644", "size": 10, "sha": "2"},
            {"path": "c.txt", "mode": "100644", "size": 10, "sha": "3"},
        ]
        with pytest.raises(FetchError, match="melebihi batas"):
            _select(entries, cfg["limits"], {"symlinks": [], "submodules": [], "skipped_large": 0, "truncated": False, "notes": []})

        cfg_bytes = _cfg(max_files=10, max_total_bytes=15, fail_on_limit=True)
        with pytest.raises(FetchError, match="Ukuran total"):
            _select(entries, cfg_bytes["limits"], {"symlinks": [], "submodules": [], "skipped_large": 0, "truncated": False, "notes": []})

    def test_limits_truncate_when_fail_on_limit_false(self):
        cfg = _cfg(max_files=10, max_total_bytes=20, fail_on_limit=False)
        entries = [
            {"path": "a.txt", "mode": "100644", "size": 15, "sha": "1"},
            {"path": "b.txt", "mode": "100644", "size": 15, "sha": "2"},
        ]
        meta = {"symlinks": [], "submodules": [], "skipped_large": 0, "truncated": False, "notes": []}
        keep = _select(entries, cfg["limits"], meta)
        assert len(keep) == 1
        assert meta["truncated"] is True


class TestSafeCloneValidation:
    def test_rejects_nonempty_dest_or_flag_dest(self, tmp_path):
        non_empty = tmp_path / "existing"
        non_empty.mkdir()
        (non_empty / "file.txt").write_text("hi", encoding="utf-8")

        with pytest.raises(FetchError):
            safe_clone("https://github.com/owner/repo", str(non_empty), _cfg())

        with pytest.raises(FetchError):
            safe_clone("https://github.com/owner/repo", "-evil", _cfg())

    def test_safe_clone_passes_hardened_flags(self, tmp_path):
        dest = tmp_path / "target"
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs["env"]
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with patch("pregate.fetcher.subprocess.run", side_effect=fake_run):
            safe_clone("https://github.com/owner/repo", str(dest), _cfg())

        cmd = captured["cmd"]
        assert "core.symlinks=false" in cmd
        assert "core.fsmonitor=false" in cmd
        assert "submodule.recurse=false" in cmd
        assert "protocol.allow=never" in cmd
        assert "protocol.https.allow=always" in cmd
        assert "http.followRedirects=false" in cmd
        assert f"core.hooksPath={os.devnull}" in cmd
        assert "--no-recurse-submodules" in cmd
        assert captured["env"]["GIT_ALLOW_PROTOCOL"] == "https"
        assert captured["env"]["GIT_TERMINAL_PROMPT"] == "0"
