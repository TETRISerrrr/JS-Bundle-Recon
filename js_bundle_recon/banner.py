"""Console banner shown at the start of every CLI invocation."""

import sys
from typing import TextIO

BANNER = r"""██████╗░░░░██╗░░░██╗  ░░██╗░░░██╗░██╗░
██╔══██╗░░░╚██╗░██╔╝  ░██╔╝██████████╗
██████╦╝░░░░╚████╔╝░  ██╔╝░╚═██╔═██╔═╝
██╔══██╗░░░░░╚██╔╝░░  ╚██╗░██████████╗
██████╦╝██╗░░░██║░░░  ░╚██╗╚██╔═██╔══╝
╚═════╝░╚═╝░░░╚═╝░░░  ░░╚═╝░╚═╝░╚═╝░░░"""


def print_banner(file: TextIO | None = None) -> None:
    """Print the project banner without polluting JSON written to stdout."""
    print(BANNER, file=file or sys.stderr, flush=True)
