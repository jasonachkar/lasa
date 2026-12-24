#!/usr/bin/env python3
"""Record a command with a real pseudo-terminal at a specified width."""
import argparse
import errno
import fcntl
import os
from pathlib import Path
import pty
import struct
import subprocess  # nosec B404 # subprocess runs fixed tools with argument lists
import termios

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--columns", type=int, required=True)
parser.add_argument("--rows", type=int, default=44)
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("command", nargs=argparse.REMAINDER)
options = parser.parse_args()
command = options.command[1:] if options.command[:1] == ["--"] else options.command
if not command:
    parser.error("provide a command after --")

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", options.rows, options.columns, 0, 0))
options.output.parent.mkdir(parents=True, exist_ok=True)
with subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave) as child:  # nosec B603 # argv list, no shell; test-only inputs
    os.close(slave)
    with options.output.open("wb") as output:
        while True:
            try:
                data = os.read(master, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            output.write(data)
    os.close(master)
    raise SystemExit(child.wait())
