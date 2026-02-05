import sys
import os
import ast
import dis
import types
import inspect
import marshal
import base64
import zlib
import re
import json
import hashlib
from datetime import datetime
from io import StringIO
from contextlib import redirect_stdout, redirect_stderr
from collections import defaultdict

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    MAGENTA = '\033[35m'

class AdvancedDeobfuscator:
    def __init__(self):
        self.captured_layers = []
        self.memory_dumps = []
        self.extracted_keys = []
        self.extracted_strings = []
        self.encoding_methods = set()
        self.constants_found = []
        self.bytecode_analysis = []
        self.ast_analysis = []
        
        self.original_compile = compile
        self.original_exec = exec
        self.original_eval = eval
        
        self.session_id = hashlib.md5(str(datetime.now()).encode()).hexdigest()[:8]
        self.start_time = datetime.now()
        
    def print_banner(self):
        banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║  {Colors.BOLD}██████╗ ██╗   ██╗    ██████╗ ███████╗ ██████╗ ██████╗{Colors.ENDC}{Colors.CYAN}              ║
║  {Colors.BOLD}██╔══██╗╚██╗ ██╔╝    ██╔══██╗██╔════╝██╔═══██╗██╔══██╗{Colors.ENDC}{Colors.CYAN}             ║
║  {Colors.BOLD}██████╔╝ ╚████╔╝     ██║  ██║█████╗  ██║   ██║██████╔╝{Colors.ENDC}{Colors.CYAN}             ║
║  {Colors.BOLD}██╔═══╝   ╚██╔╝      ██║  ██║██╔══╝  ██║   ██║██╔══██╗{Colors.ENDC}{Colors.CYAN}             ║
║  {Colors.BOLD}██║        ██║       ██████╔╝███████╗╚██████╔╝██████╔╝{Colors.ENDC}{Colors.CYAN}             ║
║  {Colors.BOLD}╚═╝        ╚═╝       ╚═════╝ ╚══════╝ ╚═════╝ ╚═════╝{Colors.ENDC}{Colors.CYAN}              ║
║                                                                      ║
║                  {Colors.MAGENTA}Made with {Colors.RED}♥{Colors.MAGENTA} by xssix{Colors.CYAN}                             ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝{Colors.ENDC}
"""
        print(banner)
        
    def log(self, message, level="INFO"):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        timestamp = f"{int(elapsed//60):02d}:{int(elapsed%60):02d}.{int((elapsed%1)*1000):03d}"
        
        color = {
            "INFO": Colors.BLUE,
            "SUCCESS": Colors.GREEN,
            "WARNING": Colors.YELLOW,
            "ERROR": Colors.RED,
            "CRITICAL": Colors.RED + Colors.BOLD,
            "CAPTURE": Colors.CYAN,
            "KEY": Colors.YELLOW + Colors.BOLD
        }.get(level, Colors.ENDC)
        
        print(f"{color}[{timestamp}] [{level}]{Colors.ENDC} {message}")
    
    def extract_strings(self, code):
        strings = re.findall(r'["\']([^"\']{4,})["\']', code)
        for s in strings:
            if s not in self.extracted_strings:
                self.extracted_strings.append(s)
                if len(s) < 100:
                    self.log(f"String found: '{s}'", "CAPTURE")
    
    def detect_encoding(self, code):
        patterns = {
            'base64': r'base64\.(b64decode|b64encode)',
            'zlib': r'zlib\.(decompress|compress)',
            'marshal': r'marshal\.(loads|dumps)',
            'hex': r'\.fromhex\(|\.hex\(',
            'rot13': r'\.encode\(["\']rot[_-]?13',
            'xor': r'\^|\bxor\b',
            'aes': r'AES\.|Crypto\.Cipher',
            'gzip': r'gzip\.(decompress|compress)'
        }
        
        for method, pattern in patterns.items():
            if re.search(pattern, code, re.IGNORECASE):
                if method not in self.encoding_methods:
                    self.encoding_methods.add(method)
                    self.log(f"Encoding method detected: {method.upper()}", "CAPTURE")
    
    def extract_keys(self, code):
        key_patterns = [
            (r'key\s*=\s*["\']([^"\']+)["\']', 'String Key'),
            (r'password\s*=\s*["\']([^"\']+)["\']', 'Password'),
            (r'secret\s*=\s*["\']([^"\']+)["\']', 'Secret'),
            (r'token\s*=\s*["\']([^"\']+)["\']', 'Token'),
            (r'b["\']([A-Za-z0-9+/=]{20,})["\']', 'Base64 Key'),
            (r'0x[0-9a-fA-F]{8,}', 'Hex Key'),
        ]
        
        for pattern, key_type in key_patterns:
            matches = re.findall(pattern, code)
            for match in matches:
                key_info = {
                    'type': key_type,
                    'value': match,
                    'timestamp': datetime.now().isoformat()
                }
                if key_info not in self.extracted_keys:
                    self.extracted_keys.append(key_info)
                    display_val = match[:50] + "..." if len(match) > 50 else match
                    self.log(f"Key extracted [{key_type}]: {display_val}", "KEY")
    
    def analyze_ast(self, code):
        try:
            tree = ast.parse(code)
            
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ['exec', 'eval', 'compile', '__import__']:
                            self.log(f"AST: Found {node.func.id} call", "CAPTURE")
                
                if isinstance(node, ast.Constant):
                    if isinstance(node.value, str) and len(node.value) > 20:
                        self.constants_found.append(node.value)
                        
            self.ast_analysis.append({
                'nodes': len(list(ast.walk(tree))),
                'body': len(tree.body)
            })
            
        except Exception as e:
            self.log(f"AST analysis failed: {e}", "WARNING")
    
    def hook_compile(self, source, filename, mode, flags=0, dont_inherit=False, optimize=-1):
        if isinstance(source, str):
            self.log(f"COMPILE hook triggered: {filename} ({len(source)} chars)", "CAPTURE")
            self.extract_strings(source)
            self.detect_encoding(source)
            self.extract_keys(source)
            self.analyze_ast(source)
            
            self.captured_layers.append({
                'type': 'compile',
                'source': source,
                'filename': filename,
                'mode': mode,
                'size': len(source),
                'timestamp': datetime.now().isoformat()
            })
            
        return self.original_compile(source, filename, mode, flags, dont_inherit, optimize)
    
    def hook_exec(self, obj, globals=None, locals=None):
        if isinstance(obj, str):
            self.log(f"EXEC hook triggered ({len(obj)} chars)", "CAPTURE")
            self.extract_strings(obj)
            self.detect_encoding(obj)
            self.extract_keys(obj)
            self.analyze_ast(obj)
            
            self.captured_layers.append({
                'type': 'exec',
                'source': obj,
                'size': len(obj),
                'timestamp': datetime.now().isoformat()
            })
            
            self.memory_dumps.append({
                'layer': len(self.captured_layers),
                'content': obj,
                'hash': hashlib.sha256(obj.encode()).hexdigest(),
                'timestamp': datetime.now().isoformat()
            })
            
        return self.original_exec(obj, globals, locals)
    
    def hook_eval(self, source, globals=None, locals=None):
        if isinstance(source, str):
            self.log(f"EVAL hook triggered ({len(source)} chars)", "CAPTURE")
            self.extract_strings(source)
            self.detect_encoding(source)
            self.extract_keys(source)
            self.analyze_ast(source)
            
            self.captured_layers.append({
                'type': 'eval',
                'source': source,
                'size': len(source),
                'timestamp': datetime.now().isoformat()
            })
            
        return self.original_eval(source, globals, locals)
    
    def analyze_bytecode(self, code_obj, depth=0):
        try:
            self.log(f"Analyzing bytecode: {code_obj.co_name} (depth {depth})", "INFO")
            
            analysis = {
                'name': code_obj.co_name,
                'filename': code_obj.co_filename,
                'argcount': code_obj.co_argcount,
                'varnames': list(code_obj.co_varnames),
                'names': list(code_obj.co_names),
                'constants': [],
                'instructions': [],
                'depth': depth
            }
            
            for const in code_obj.co_consts:
                if isinstance(const, types.CodeType):
                    analysis['constants'].append(self.analyze_bytecode(const, depth + 1))
                elif isinstance(const, (str, int, float, bytes)):
                    analysis['constants'].append(repr(const))
                    if isinstance(const, str) and len(const) > 10:
                        self.extract_strings(const)
            
            instructions = list(dis.get_instructions(code_obj))
            for instr in instructions[:50]:
                analysis['instructions'].append({
                    'opname': instr.opname,
                    'argval': str(instr.argval)[:100]
                })
            
            self.bytecode_analysis.append(analysis)
            return analysis
            
        except Exception as e:
            self.log(f"Bytecode analysis error: {e}", "WARNING")
            return None
    
    def deobfuscate_file(self, filepath):
        self.log(f"Starting deobfuscation: {filepath}", "INFO")
        self.log(f"Session ID: {self.session_id}", "INFO")
        
        if not os.path.exists(filepath):
            self.log(f"File not found: {filepath}", "ERROR")
            return False
        
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            obfuscated_code = f.read()
        
        file_hash = hashlib.sha256(obfuscated_code.encode()).hexdigest()
        self.log(f"File size: {len(obfuscated_code)} bytes", "INFO")
        self.log(f"File SHA256: {file_hash}", "INFO")
        
        self.log("Performing static AST analysis...", "INFO")
        self.analyze_ast(obfuscated_code)
        
        self.log("Installing runtime hooks...", "INFO")
        builtins_backup = __builtins__.__dict__.copy()
        
        try:
            __builtins__.__dict__['compile'] = self.hook_compile
            __builtins__.__dict__['exec'] = self.hook_exec
            __builtins__.__dict__['eval'] = self.hook_eval
            
            self.log("Hooks installed successfully", "SUCCESS")
            
            safe_globals = {
                '__builtins__': __builtins__,
                '__name__': '__main__',
                '__file__': filepath,
            }
            
            self.log("Compiling obfuscated code...", "INFO")
            try:
                compiled = self.original_compile(obfuscated_code, filepath, 'exec')
                self.log("Code compiled successfully", "SUCCESS")
                
                self.log("Analyzing bytecode structure...", "INFO")
                self.analyze_bytecode(compiled)
                
                self.log("Executing code to capture runtime deobfuscation...", "INFO")
                self.original_exec(compiled, safe_globals)
                self.log("Execution completed", "SUCCESS")
                
            except Exception as e:
                self.log(f"Execution error: {e}", "WARNING")
                self.log("Attempting direct execution...", "INFO")
                try:
                    self.original_exec(obfuscated_code, safe_globals)
                    self.log("Direct execution successful", "SUCCESS")
                except Exception as e2:
                    self.log(f"Direct execution failed: {e2}", "ERROR")
            
        finally:
            __builtins__.__dict__.update(builtins_backup)
            self.log("Hooks removed, builtins restored", "INFO")
        
        return True
    
    def print_statistics(self):
        print(f"\n{Colors.CYAN}{'='*70}")
        print(f"{Colors.BOLD}DEOBFUSCATION STATISTICS{Colors.ENDC}")
        print(f"{Colors.CYAN}{'='*70}{Colors.ENDC}\n")
        
        stats = [
            ("Execution Layers Captured", len(self.captured_layers), Colors.GREEN),
            ("Memory Dumps Created", len(self.memory_dumps), Colors.CYAN),
            ("Keys Extracted", len(self.extracted_keys), Colors.YELLOW),
            ("Strings Extracted", len(self.extracted_strings), Colors.BLUE),
            ("Encoding Methods", len(self.encoding_methods), Colors.YELLOW),
            ("Bytecode Objects Analyzed", len(self.bytecode_analysis), Colors.GREEN),
        ]
        
        for label, value, color in stats:
            print(f"{color}▸{Colors.ENDC} {label:.<50} {color}{value}{Colors.ENDC}")
        
        print(f"\n{Colors.CYAN}{'='*70}{Colors.ENDC}\n")
    
    def print_detailed_results(self):
        if self.captured_layers:
            print(f"\n{Colors.BOLD}{Colors.GREEN}╔══════════════════════════════════════════════════════════════════════╗")
            print(f"║                      CAPTURED EXECUTION LAYERS                       ║")
            print(f"╚══════════════════════════════════════════════════════════════════════╝{Colors.ENDC}\n")
            
            for idx, layer in enumerate(self.captured_layers, 1):
                print(f"{Colors.CYAN}┌─ Layer {idx} ─ {layer['type'].upper()} ─ {layer['size']} bytes ─────────────────{Colors.ENDC}")
                source = layer['source']
                preview = source[:500] if len(source) > 500 else source
                print(f"{Colors.ENDC}{preview}")
                if len(source) > 500:
                    print(f"{Colors.YELLOW}... (truncated, {len(source)} total chars){Colors.ENDC}")
                print(f"{Colors.CYAN}└{'─'*68}{Colors.ENDC}\n")
        
        if self.memory_dumps:
            print(f"\n{Colors.BOLD}{Colors.MAGENTA}╔══════════════════════════════════════════════════════════════════════╗")
            print(f"║                          MEMORY DUMPS                                ║")
            print(f"╚══════════════════════════════════════════════════════════════════════╝{Colors.ENDC}\n")
            
            for idx, dump in enumerate(self.memory_dumps, 1):
                print(f"{Colors.MAGENTA}[DUMP {idx}] Layer {dump['layer']} - SHA256: {dump['hash'][:16]}...{Colors.ENDC}")
                content = dump['content']
                preview = content[:300] if len(content) > 300 else content
                print(f"{Colors.ENDC}{preview}")
                if len(content) > 300:
                    print(f"{Colors.YELLOW}... (truncated){Colors.ENDC}")
                print()
        
        if self.extracted_keys:
            print(f"\n{Colors.BOLD}{Colors.YELLOW}╔══════════════════════════════════════════════════════════════════════╗")
            print(f"║                         EXTRACTED KEYS                               ║")
            print(f"╚══════════════════════════════════════════════════════════════════════╝{Colors.ENDC}\n")
            
            for idx, key in enumerate(self.extracted_keys, 1):
                print(f"{Colors.YELLOW}[{idx}] {key['type']}:{Colors.ENDC} {key['value'][:100]}")
        
        if self.encoding_methods:
            print(f"\n{Colors.BOLD}{Colors.BLUE}╔══════════════════════════════════════════════════════════════════════╗")
            print(f"║                      ENCODING METHODS DETECTED                       ║")
            print(f"╚══════════════════════════════════════════════════════════════════════╝{Colors.ENDC}\n")
            
            for method in self.encoding_methods:
                print(f"{Colors.BLUE}▸{Colors.ENDC} {method.upper()}")

def main():
    deob = AdvancedDeobfuscator()
    deob.print_banner()
    
    if len(sys.argv) < 2:
        print(f"{Colors.YELLOW}Usage:{Colors.ENDC} python pydeob.py <obfuscated_file.py>")
        print(f"\n{Colors.CYAN}You can also drag and drop a file onto this script!{Colors.ENDC}\n")
        
        input_file = input(f"{Colors.GREEN}Enter path to obfuscated file:{Colors.ENDC} ").strip().strip('"')
        if not input_file:
            print(f"{Colors.RED}No file specified. Exiting.{Colors.ENDC}")
            sys.exit(1)
    else:
        input_file = sys.argv[1].strip().strip('"')
    
    print(f"\n{Colors.CYAN}{'─'*70}{Colors.ENDC}")
    
    success = deob.deobfuscate_file(input_file)
    
    if success:
        deob.print_statistics()
        deob.print_detailed_results()
        
        print(f"\n{Colors.GREEN}{'='*70}")
        print(f"{Colors.BOLD}DEOBFUSCATION COMPLETE!{Colors.ENDC}")
        print(f"{Colors.GREEN}{'='*70}{Colors.ENDC}\n")
    else:
        print(f"\n{Colors.RED}Deobfuscation failed!{Colors.ENDC}\n")

if __name__ == "__main__":
    main()
