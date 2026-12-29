from rich.console import Console
from rich.theme import Theme

theme = Theme({
    "info": "cyan",
    "success": "green",
    "warning": "yellow",
    "error": "red bold",
    "module": "magenta bold",
    "target": "blue bold",
})

console = Console(theme=theme)


def banner():
    console.print(r"""
[red]  ____                  _
 / ___| _ __   ___  ___| |_ _ __ _____  __
 \___ \| '_ \ / _ \/ __| __| '__/ _ \ \/ /
  ___) | |_) |  __/ (__| |_| | |  __/>  <
 |____/| .__/ \___|\___|\__|_|  \___/_/\_\
       |_| [/red]
 [dim]v1.1.0 — VAPT Reconnaissance Tool[/dim]
""")


def info(msg: str):
    console.print(f"[info][*][/info] {msg}")


def success(msg: str):
    console.print(f"[success][+][/success] {msg}")


def warning(msg: str):
    console.print(f"[warning][!][/warning] {msg}")


def error(msg: str):
    console.print(f"[error][-][/error] {msg}")


def module_start(name: str):
    console.print(f"\n[module]{'='*60}[/module]")
    console.print(f"[module]  Module: {name}[/module]")
    console.print(f"[module]{'='*60}[/module]")
