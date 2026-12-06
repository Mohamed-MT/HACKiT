from rich.console import Console
from rich.text import Text

from hackit import __version__

BANNER = r"""
 ██╗  ██╗ █████╗  ██████╗██╗  ██╗██╗████████╗
 ██║  ██║██╔══██╗██╔════╝██║ ██╔╝██║╚══██╔══╝
 ███████║███████║██║     █████╔╝ ██║   ██║
 ██╔══██║██╔══██║██║     ██╔═██╗ ██║   ██║
 ██║  ██║██║  ██║╚██████╗██║  ██╗██║   ██║
 ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝   ╚═╝
"""


def print_banner(console: Console) -> None:
    text = Text(BANNER, style="bold magenta")
    console.print(text)
    console.print(
        f"  [cyan]AI teacher for Kali Linux and authorized security testing[/]  "
        f"[dim]v{__version__}[/]",
        justify="left",
    )
    console.print(
        "  [dim]Ask in plain English and learn step by step. HACKiT never runs commands. "
        "Type 'help' for commands, 'exit' to quit.[/]\n"
    )
