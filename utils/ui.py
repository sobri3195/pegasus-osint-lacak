from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme
from rich.style import Style

# Custom Theme for Pegasus Aesthetic (Cyberpunk/Hacker vibes)
custom_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "error": "bold red",
    "success": "bold green",
    "title": "bold magenta",
    "metric": "blue",
})

console = Console(theme=custom_theme)

def print_banner():
    banner_text = r"""
    ____  ______ ____ ___   _____ __  __ _____ 
   / __ \/ ____// __ //   | / ___// / / // ___/
  / /_/ / __/  / /_/ // /| | \__ \/ / / /\__ \ 
 / ____/ /___ / _, _// ___ |___/ / /_/ /___/ / 
/_/   /_____//_/ |_|/_/  |_|/____/\____//____/  
                                               
      OSINT & RECONNAISSANCE TOOLKIT v1.0
    """
    panel = Panel(
        Text(banner_text, justify="center", style="bold cyan"),
        subtitle="[bold white]Trace. Analyze. Reveal.[/bold white]",
        border_style="magenta",
        expand=False
    )
    console.print(panel)

def print_header(text):
    console.print(Panel(Text(text, justify="center", style="bold white"), style="blue"))

def print_success(text):
    console.print(f"[success][+] {text}[/success]")

def print_error(text):
    console.print(f"[error][!] {text}[/error]")

def print_info(text):
    console.print(f"[info][*] {text}[/info]")

def print_audit_result(key, value):
    console.print(f"  [metric]>[/metric] [bold white]{key}:[/bold white] [yellow]{value}[/yellow]")
