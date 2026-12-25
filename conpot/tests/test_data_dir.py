"""Where uploads are kept when the configuration sets no file system paths."""

from configparser import ConfigParser

import pytest

from conpot.cli import vfs_urls


def _config(fs_url, data_fs_url):
    config = ConfigParser()
    config["virtual_file_system"] = {"fs_url": fs_url, "data_fs_url": data_fs_url}
    return config


def test_data_dir_replaces_the_default_and_is_created(tmp_path):
    data_dir = tmp_path / "lib" / "data"
    urls = vfs_urls(_config("default", "default"), str(data_dir))
    assert urls == (None, str(data_dir))
    assert data_dir.is_dir()


def test_without_data_dir_the_default_stays():
    assert vfs_urls(_config("default", "default"), None) == (None, None)


def test_configured_paths_win_over_data_dir(tmp_path):
    data_dir = tmp_path / "unused"
    urls = vfs_urls(_config("tar:///fs.tar", "/srv/uploads"), str(data_dir))
    assert urls == ("tar:///fs.tar", "/srv/uploads")
    assert not data_dir.exists()


def test_data_dir_that_cannot_be_created_fails(tmp_path):
    (tmp_path / "file").write_text("")
    with pytest.raises(OSError):
        vfs_urls(_config("default", "default"), str(tmp_path / "file" / "data"))
