"""
Terminal UI Module - Enhanced Edition
Beautiful Rich-based interactive interface
"""
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import track, Progress, SpinnerColumn, TextColumn
from rich.prompt import Prompt, Confirm
from rich.syntax import Syntax
from rich.tree import Tree
from rich import box
from rich.layout import Layout
from rich.live import Live
import typer
from pathlib import Path
from typing import Optional
import time

from . import modern, classical, keys, utils, cli

console = Console()
app = typer.Typer(
    help="🔐 EDT — Encryption Decryption Tool. Beautiful. Powerful.",
    add_completion=False,
    rich_markup_mode="rich"
)


# ============================================================================
# STYLING
# ============================================================================

THEME = {
    "header": "bold bright_cyan",
    "success": "bold green",
    "error": "bold red",
    "warning": "bold yellow",
    "info": "bold blue",
    "cipher": "magenta",
    "key": "yellow",
}


def print_banner():
    """Display EDT banner"""
    banner = """
    ╔═══════════════════════════════════════════════════╗
    ║                                                   ║
    ║   [bold bright_cyan]███████╗██████╗ ████████╗[/]                    ║
    ║   [bold bright_cyan]██╔════╝██╔══██╗╚══██╔══╝[/]                    ║
    ║   [bold bright_cyan]█████╗  ██║  ██║   ██║[/]                       ║
    ║   [bold bright_cyan]██╔══╝  ██║  ██║   ██║[/]                       ║
    ║   [bold bright_cyan]███████╗██████╔╝   ██║[/]                       ║
    ║   [bold bright_cyan]╚══════╝╚═════╝    ╚═╝[/]                       ║
    ║                                                   ║
    ║   [dim]Encryption Decryption Tool[/]                   ║
    ║   [dim]Pure text encryption. No compromises.[/]        ║
    ╚═══════════════════════════════════════════════════╝
    """
    console.print(banner)


# ============================================================================
# ENCRYPTION COMMANDS
# ============================================================================

@app.command()
def encrypt(
    text: str = typer.Argument(..., help="Text to encrypt"),
    algorithm: str = typer.Option("aes-gcm", "-a", "--algo", help="Algorithm"),
    key: Optional[str] = typer.Option(None, "-k", "--key", help="Encryption key/password"),
    output: Optional[str] = typer.Option(None, "-o", "--output", help="Output file"),
    compress: bool = typer.Option(False, "--compress", help="Compress before encryption"),
):
    """🔒 Encrypt text with specified algorithm"""
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task(f"[cyan]Encrypting with {algorithm.upper()}...", total=None)
        
        try:
            # Handle different algorithms
            if algorithm == "aes-gcm":
                password = key or Prompt.ask("[yellow]Enter password", password=True)
                ct = modern.aes_encrypt(text, password, mode="gcm")
                result = utils.encode_base64(ct)
            
            elif algorithm == "chacha20":
                password = key or Prompt.ask("[yellow]Enter password", password=True)
                ct = modern.chacha20_encrypt(text, password)
                result = utils.encode_base64(ct)
            
            elif algorithm == "caesar":
                shift = int(key or Prompt.ask("[yellow]Enter shift (0-25)"))
                result = classical.caesar_encrypt(text, shift)
            
            elif algorithm == "vigenere":
                keyword = key or Prompt.ask("[yellow]Enter keyword")
                result = classical.vigenere_encrypt(text, keyword)
            
            elif algorithm == "playfair":
                keyword = key or Prompt.ask("[yellow]Enter keyword")
                result = classical.playfair_encrypt(text, keyword)
            
            else:
                console.print(f"[red]✗[/] Unsupported algorithm: {algorithm}")
                raise typer.Exit(1)
            
            progress.update(task, completed=True)
        
        except Exception as e:
            console.print(f"\n[red]✗ Encryption failed:[/] {e}")
            raise typer.Exit(1)
    
    # Display result
    if output:
        utils.write_file(output, result)
        console.print(Panel(
            f"[green]✓ Encrypted successfully[/]\n"
            f"[dim]Output:[/] {output}\n"
            f"[dim]Algorithm:[/] {algorithm.upper()}",
            title="[bold green]SUCCESS[/]",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold cyan]CIPHERTEXT[/]\n\n"
            f"[yellow]{result}[/]\n\n"
            f"[dim]Algorithm:[/] {algorithm.upper()}",
            title="[bold]🔒 ENCRYPTED[/]",
            border_style="cyan",
            expand=False
        ))


@app.command()
def decrypt(
    ciphertext: str = typer.Argument(..., help="Ciphertext or file path"),
    algorithm: str = typer.Option("aes-gcm", "-a", "--algo", help="Algorithm"),
    key: Optional[str] = typer.Option(None, "-k", "--key", help="Decryption key/password"),
    output: Optional[str] = typer.Option(None, "-o", "--output", help="Output file"),
):
    """🔓 Decrypt ciphertext"""
    
    # Load from file if path exists
    if Path(ciphertext).exists():
        ciphertext = utils.read_file(ciphertext)
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task(f"[cyan]Decrypting with {algorithm.upper()}...", total=None)
        
        try:
            if algorithm == "aes-gcm":
                password = key or Prompt.ask("[yellow]Enter password", password=True)
                ct = utils.decode_base64(ciphertext)
                result = modern.aes_decrypt(ct, password, mode="gcm")
            
            elif algorithm == "chacha20":
                password = key or Prompt.ask("[yellow]Enter password", password=True)
                ct = utils.decode_base64(ciphertext)
                result = modern.chacha20_decrypt(ct, password)
            
            elif algorithm == "caesar":
                shift = int(key or Prompt.ask("[yellow]Enter shift (0-25)"))
                result = classical.caesar_decrypt(ciphertext, shift)
            
            elif algorithm == "vigenere":
                keyword = key or Prompt.ask("[yellow]Enter keyword")
                result = classical.vigenere_decrypt(ciphertext, keyword)
            
            elif algorithm == "playfair":
                keyword = key or Prompt.ask("[yellow]Enter keyword")
                result = classical.playfair_decrypt(ciphertext, keyword)
            
            else:
                console.print(f"[red]✗[/] Unsupported algorithm: {algorithm}")
                raise typer.Exit(1)
            
            progress.update(task, completed=True)
        
        except Exception as e:
            console.print(f"\n[red]✗ Decryption failed:[/] {e}")
            raise typer.Exit(1)
    
    # Display result
    if output:
        utils.write_file(output, result)
        console.print(Panel(
            f"[green]✓ Decrypted successfully[/]\n"
            f"[dim]Output:[/] {output}",
            title="[bold green]SUCCESS[/]",
            border_style="green"
        ))
    else:
        console.print(Panel(
            f"[bold green]PLAINTEXT[/]\n\n"
            f"[white]{result}[/]",
            title="[bold]🔓 DECRYPTED[/]",
            border_style="green",
            expand=False
        ))


# ============================================================================
# HASHING
# ============================================================================

@app.command()
def hash(
    text: str = typer.Argument(..., help="Text to hash"),
    algorithm: str = typer.Option("sha256", "-a", "--algo", help="Hash algorithm"),
    output: Optional[str] = typer.Option(None, "-o", "--output", help="Output file"),
):
    """#️⃣ Generate cryptographic hash"""
    
    # Load from file if path exists
    if Path(text).exists():
        text = utils.read_file(text)
    
    # Compute hash
    if algorithm == "sha256":
        result = modern.sha256_hash(text)
    elif algorithm == "sha512":
        result = modern.sha512_hash(text)
    elif algorithm == "sha3-256":
        result = modern.sha3_256_hash(text)
    elif algorithm == "blake2b":
        result = modern.blake2b_hash(text)
    else:
        console.print(f"[red]✗[/] Unsupported hash: {algorithm}")
        raise typer.Exit(1)
    
    if output:
        utils.write_file(output, result)
        console.print(f"[green]✓[/] Hash saved to {output}")
    else:
        console.print(Panel(
            f"[bold magenta]{algorithm.upper()}[/]\n\n"
            f"[yellow]{result}[/]",
            title="[bold]#️⃣ HASH[/]",
            border_style="magenta",
            expand=False
        ))


# ============================================================================
# KEY GENERATION
# ============================================================================

@app.command()
def keygen(
    key_type: str = typer.Argument(..., help="Key type: rsa, ecc, ed25519"),
    output: str = typer.Option("keypair", "-o", "--output", help="Output base name"),
    size: int = typer.Option(4096, "--size", help="RSA key size"),
    curve: str = typer.Option("p384", "--curve", help="ECC curve"),
    password: bool = typer.Option(False, "--password", help="Password-protect private key"),
):
    """🔑 Generate cryptographic keypair"""
    
    print_banner()
    
    key_pass = None
    if password:
        key_pass = Prompt.ask("[yellow]Enter password for private key", password=True)
        confirm = Prompt.ask("[yellow]Confirm password", password=True)
        if key_pass != confirm:
            console.print("[red]✗ Passwords don't match[/]")
            raise typer.Exit(1)
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        task = progress.add_task(f"[cyan]Generating {key_type.upper()} keypair...", total=None)
        
        try:
            if key_type == "rsa":
                priv, pub = keys.generate_rsa_keys(key_size=size, password=key_pass)
                info = f"RSA-{size}"
            elif key_type == "ecc":
                priv, pub = keys.generate_ecc_keys(curve=curve, password=key_pass)
                info = f"ECC-{curve.upper()}"
            elif key_type == "ed25519":
                priv, pub = keys.generate_ed25519_keys(password=key_pass)
                info = "Ed25519"
            else:
                console.print(f"[red]✗[/] Unknown key type: {key_type}")
                raise typer.Exit(1)
            
            priv_path, pub_path = keys.save_keypair(priv, pub, base_name=output)
            progress.update(task, completed=True)
        
        except Exception as e:
            console.print(f"\n[red]✗ Key generation failed:[/] {e}")
            raise typer.Exit(1)
    
    # Display success
    table = Table(title="[bold green]✓ Keypair Generated[/]", box=box.ROUNDED)
    table.add_column("Item", style="cyan")
    table.add_column("Value", style="white")
    
    table.add_row("Type", info)
    table.add_row("Private Key", f"[green]{priv_path}[/]")
    table.add_row("Public Key", f"[blue]{pub_path}[/]")
    table.add_row("Protected", "Yes" if password else "No")
    
    console.print(table)


# ============================================================================
# ALGORITHM LISTING
# ============================================================================

@app.command()
def algorithms():
    """📋 List all supported algorithms"""
    
    print_banner()
    
    # Classical algorithms
    classical_table = Table(title="[bold cyan]Classical Ciphers[/]", box=box.ROUNDED)
    classical_table.add_column("Algorithm", style="magenta")
    classical_table.add_column("Type", style="cyan")
    classical_table.add_column("Security", style="yellow")
    
    for algo in cli.get_classical_algorithms():
        info = cli.get_algorithm_info(algo)
        classical_table.add_row(algo, info['type'], info['security'])
    
    console.print(classical_table)
    console.print()
    
    # Modern algorithms
    modern_table = Table(title="[bold cyan]Modern Cryptography[/]", box=box.ROUNDED)
    modern_table.add_column("Algorithm", style="magenta")
    modern_table.add_column("Type", style="cyan")
    modern_table.add_column("Security", style="green")
    
    for algo in cli.get_modern_algorithms():
        info = cli.get_algorithm_info(algo)
        modern_table.add_row(algo, info['type'], info['security'])
    
    console.print(modern_table)
    console.print()
    
    # Hash functions
    hash_table = Table(title="[bold cyan]Hash Functions[/]", box=box.ROUNDED)
    hash_table.add_column("Algorithm", style="magenta")
    hash_table.add_column("Output Size", style="cyan")
    
    for algo in cli.get_hash_algorithms():
        info = cli.get_algorithm_info(algo)
        hash_table.add_row(algo, info.get('output', 'varies'))
    
    console.print(hash_table)


# ============================================================================
# FILE OPERATIONS
# ============================================================================

@app.command()
def encrypt_file(
    input_file: str = typer.Argument(..., help="Input file path"),
    output_file: str = typer.Argument(..., help="Output file path"),
    password: str = typer.Option(..., "-p", "--password", prompt=True, hide_input=True),
    algorithm: str = typer.Option("aes-gcm", "-a", "--algo"),
):
    """📁 Encrypt entire file"""
    
    input_path = Path(input_file)
    if not input_path.exists():
        console.print(f"[red]✗[/] File not found: {input_file}")
        raise typer.Exit(1)
    
    file_size = input_path.stat().st_size
    
    with Progress(console=console) as progress:
        task = progress.add_task(f"[cyan]Encrypting {input_path.name}...", total=file_size)
        
        try:
            modern.encrypt_file(input_file, output_file, password, algorithm)
            progress.update(task, completed=file_size)
        except Exception as e:
            console.print(f"\n[red]✗ Encryption failed:[/] {e}")
            raise typer.Exit(1)
    
    console.print(Panel(
        f"[green]✓ File encrypted successfully[/]\n"
        f"[dim]Input:[/] {input_file}\n"
        f"[dim]Output:[/] {output_file}\n"
        f"[dim]Algorithm:[/] {algorithm.upper()}",
        title="[bold green]SUCCESS[/]",
        border_style="green"
    ))


@app.command()
def decrypt_file(
    input_file: str = typer.Argument(..., help="Encrypted file path"),
    output_file: str = typer.Argument(..., help="Output file path"),
    password: str = typer.Option(..., "-p", "--password", prompt=True, hide_input=True),
    algorithm: str = typer.Option("aes-gcm", "-a", "--algo"),
):
    """📂 Decrypt entire file"""
    
    input_path = Path(input_file)
    if not input_path.exists():
        console.print(f"[red]✗[/] File not found: {input_file}")
        raise typer.Exit(1)
    
    file_size = input_path.stat().st_size
    
    with Progress(console=console) as progress:
        task = progress.add_task(f"[cyan]Decrypting {input_path.name}...", total=file_size)
        
        try:
            modern.decrypt_file(input_file, output_file, password, algorithm)
            progress.update(task, completed=file_size)
        except Exception as e:
            console.print(f"\n[red]✗ Decryption failed:[/] {e}")
            raise typer.Exit(1)
    
    console.print(Panel(
        f"[green]✓ File decrypted successfully[/]\n"
        f"[dim]Input:[/] {input_file}\n"
        f"[dim]Output:[/] {output_file}",
        title="[bold green]SUCCESS[/]",
        border_style="green"
    ))


# ============================================================================
# ANALYSIS
# ============================================================================

@app.command()
def analyze(file_path: str = typer.Argument(..., help="File to analyze")):
    """🔍 Analyze file characteristics"""
    
    path = Path(file_path)
    if not path.exists():
        console.print(f"[red]✗[/] File not found: {file_path}")
        raise typer.Exit(1)
    
    data = utils.read_binary(file_path)
    metadata = utils.get_file_metadata(file_path)
    entropy = utils.calculate_entropy(data)
    checksum = utils.calculate_checksum(data, "sha256")
    
    # Display analysis
    table = Table(title=f"[bold cyan]Analysis: {path.name}[/]", box=box.ROUNDED)
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")
    
    table.add_row("File Size", metadata['size_formatted'])
    table.add_row("Entropy", f"{entropy:.4f} bits/byte")
    table.add_row("Likely Encrypted", "Yes ✓" if utils.is_likely_encrypted(data) else "No ✗")
    table.add_row("SHA-256", checksum[:32] + "...")
    table.add_row("Modified", time.ctime(metadata['modified']))
    
    console.print(table)


@app.command()
def info(algorithm: str = typer.Argument(..., help="Algorithm name")):
    """ℹ️  Show algorithm information"""
    
    info = cli.get_algorithm_info(algorithm)
    
    if not info:
        console.print(f"[red]✗[/] Algorithm not found: {algorithm}")
        raise typer.Exit(1)
    
    analysis = cli.analyze_security(algorithm)
    
    console.print(Panel(
        f"[bold cyan]{info['name']}[/]\n\n"
        f"[dim]Type:[/] {info['type']}\n"
        f"[dim]Category:[/] {info['category']}\n"
        f"[dim]Security:[/] {info['security']}\n"
        f"[dim]Key:[/] {info.get('key', info.get('output', 'N/A'))}\n\n"
        f"[italic]{info['description']}[/]\n\n"
        f"{analysis.get('status', analysis.get('warning', ''))}",
        title=f"[bold]Algorithm: {algorithm}[/]",
        border_style="cyan",
        expand=False
    ))


@app.command()
def version():
    """📦 Show version information"""
    print_banner()
    console.print("\n[dim]Version:[/] 2.0.0")
    console.print("[dim]Author:[/] EDT Team")
    console.print("[dim]Algorithms:[/] 18 supported\n")


if __name__ == "__main__":
    app()
