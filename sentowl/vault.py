"""Keeps the GitHub key safe: in the Mac's Keychain, or in a file only you can read on Linux."""
import os
import platform
import re
import subprocess

NAME = "Sentowl-GitHub"
SHAPE = re.compile(r"^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{20,255})$")


class Vault:
    def __init__(self, folder, mac=None):
        self.file = os.path.join(folder, "github.key")
        self.mac = platform.system() == "Darwin" if mac is None else mac

    def _security(self, *args, typed=None):
        try:
            p = subprocess.run(["/usr/bin/security"] + list(args), input=typed, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("The Mac's Keychain didn't answer.")
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()

    def save(self, key):
        if not SHAPE.match(key):  # also means it can't contain anything that the Keychain tool would misread
            raise ValueError("That doesn't look like a GitHub key. It should start with github_pat_.")
        if self.mac:  # typed in, not put on the command line, so other programs can't see it
            self._security("-i", typed=("add-generic-password -U -a sentowl -s %s -w %s\n" % (NAME, key)).encode())
            if self.load() != key:
                raise ValueError("The Mac's Keychain wouldn't save the key.")
            return
        fd = os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(key)
        os.chmod(self.file, 0o600)

    def load(self):
        if self.mac:
            code, out = self._security("find-generic-password", "-a", "sentowl", "-s", NAME, "-w")
            return out if code == 0 else ""
        try:
            with open(self.file) as f:
                return f.read().strip()
        except OSError:
            return ""

    def forget(self):
        if self.mac:
            self._security("delete-generic-password", "-a", "sentowl", "-s", NAME)
        elif os.path.exists(self.file):
            os.remove(self.file)
