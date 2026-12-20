"""Adds "Scan with SnatchAV" to the GNOME / Zorin Files context menu."""

import os
import shutil
import subprocess

from gi.repository import GObject, Nautilus


def _binary():
    local = os.path.expanduser("~/.local/bin/snatchav")
    return shutil.which("snatchav") or (local if os.access(local, os.X_OK) else None)


def _local_paths(files):
    """Local paths for the selection; remote locations without a path are skipped."""
    paths = []
    for file in files:
        location = file.get_location()
        path = location.get_path() if location else None
        if path:
            paths.append(path)
    return paths


class SnatchAVMenu(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files):
        return self._items("Selection", _local_paths(files))

    def get_background_items(self, folder):
        return self._items("Folder", _local_paths([folder]))

    def _items(self, kind, paths):
        binary = _binary()
        if not paths or not binary:
            return []
        item = Nautilus.MenuItem(
            name=f"SnatchAV::Scan{kind}",
            label="Scan with SnatchAV",
            icon="app.snatchav.SnatchAV",
        )
        item.connect("activate", self._scan, binary, paths)
        return [item]

    def _scan(self, _item, binary, paths):
        subprocess.Popen(
            [binary, "--scan", "--", *paths],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
