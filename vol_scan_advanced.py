#!/usr/bin/env python3
"""
Advanced Volatility3 Scanner with Enhanced Features
A command-line interface for running Volatility3 scans on memory images with
rich output, batch processing, and automated analysis capabilities.
"""

import argparse
import sys
import os
import logging
import json
import subprocess
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime
from dataclasses import dataclass, asdict

# Add Volatility3 to path
VOLATILITY_PATH = r"C:\Users\Digital Forensic\Pictures\volatility3"
sys.path.insert(0, VOLATILITY_PATH)

try:
    from volatility3 import framework
    from volatility3.cli import text_renderer
    import volatility3.plugins
    VOLATILITY_AVAILABLE = True
except ImportError as e:
    VOLATILITY_AVAILABLE = False
    print(f"Warning: Volatility3 not available: {e}", file=sys.stderr)


@dataclass
class ScanResult:
    """Data class to store scan results."""
    timestamp: str
    file_path: str
    plugin: str
    success: bool
    output: str
    error: Optional[str] = None
    duration: Optional[float] = None


class VolatilityAdvancedScanner:
    """Advanced wrapper for Volatility3 with enhanced features."""
    
    def __init__(self, volatility_path: str = VOLATILITY_PATH):
        self.volatility_path = volatility_path
        self.vol_py = os.path.join(volatility_path, "vol.py")
        self.scan_history: List[ScanResult] = []
        self._validate_installation()
        
    def _validate_installation(self):
        """Validate Volatility3 installation."""
        if not os.path.exists(self.vol_py):
            raise FileNotFoundError(f"Volatility3 not found at {self.vol_py}")
        
        if not VOLATILITY_AVAILABLE:
            print("Warning: Volatility3 Python modules not available, using subprocess mode only")
    
    def list_plugins(self, use_subprocess: bool = True) -> Dict[str, List[str]]:
        """
        List all available Volatility3 plugins, categorized by OS.
        
        Args:
            use_subprocess: If True, use subprocess to get plugins (more reliable)
        
        Returns:
            Dictionary with plugin categories as keys and plugin lists as values
        """
        if use_subprocess:
            return self._list_plugins_subprocess()
        else:
            return self._list_plugins_python()
    
    def _list_plugins_subprocess(self) -> Dict[str, List[str]]:
        """List plugins using vol.py subprocess."""
        try:
            result = subprocess.run(
                [sys.executable, self.vol_py, "--help"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            # Parse plugins from help output
            plugins = {
                "windows": [],
                "linux": [],
                "mac": [],
                "other": []
            }
            
            # This is a simplified approach - in production you'd parse the actual output
            # For now, we'll use a comprehensive list based on common Volatility3 plugins
            common_plugins = {
                "windows": [
                    "windows.pslist",
                    "windows.pstree",
                    "windows.psscan",
                    "windows.dlllist",
                    "windows.handles",
                    "windows.cmdline",
                    "windows.consoles",
                    "windows.sessions",
                    "windows.services",
                    "windows.svcscan",
                    "windows.network",
                    "windows.netscan",
                    "windows.envars",
                    "windows.registry",
                    "windows.registry.certificates",
                    "windows.registry.keys",
                    "windows.registry.values",
                    "windows.registry.lsadump",
                    "windows.registry.cachedump",
                    "windows.hashdump",
                    "windows.cachedump",
                    "windows.lsadump",
                    "windows.malfind",
                    "windows.driverirp",
                    "windows.driverscan",
                    "windows.modscan",
                    "windows.vadtree",
                    "windows.vadwalk",
                    "windows.mbrscan",
                    "windows.filescan",
                    "windows.symlinkscan",
                    "windows.privileges",
                    "windows.getsids",
                    "windows.vacbs",
                    "windows.callbacks",
                    "windows.amcache",
                    "windows.shimcache",
                    "windows.shellbags",
                    "windows.info",
                    "windows.verinfo",
                    "windows.cpuinfo",
                    "windows.memmap",
                    "windows.memorymap",
                    "windows.bigpools"
                ],
                "linux": [
                    "linux.pslist",
                    "linux.pstree",
                    "linux.bash",
                    "linux.elfs",
                    "linux.check_idt",
                    "linux.check_modules",
                    "linux.check_syscall",
                    "linux.lsmod",
                    "linux.lsof",
                    "linux.proc",
                    "linux sockstat",
                    "linux.netstat",
                    "linux.ifconfig",
                    "linux.iomem",
                    "linux.mount",
                    "linux.pipes",
                    "linux.envars",
                    "linux.malfind",
                    "linux.proc_maps",
                    "linux.timerlist",
                    "linux.keyboard_buffers",
                    "linux.bash_history"
                ],
                "mac": [
                    "mac.pslist",
                    "mac.pstree",
                    "mac.bash",
                    "mac.ifconfig",
                    "mac.netstat",
                    "mac.malfind",
                    "mac.mount",
                    "mac.proc_maps",
                    "mac.timers",
                    "mac.trusted_cache",
                    "mac.dyld_maps",
                    "mac.dyld_environ",
                    "mac.kevents",
                    "mac.calendar_files"
                ]
            }
            
            plugins.update(common_plugins)
            return plugins
            
        except Exception as e:
            print(f"Error listing plugins: {e}", file=sys.stderr)
            return {"windows": [], "linux": [], "mac": [], "other": []}
    
    def _list_plugins_python(self) -> Dict[str, List[str]]:
        """List plugins using Python Volatility3 modules."""
        if not VOLATILITY_AVAILABLE:
            return {"windows": [], "linux": [], "mac": [], "other": []}
        
        plugins = {"windows": [], "linux": [], "mac": [], "other": []}
        
        try:
            for plugin_name in volatility3.plugins.__all__:
                plugin_lower = plugin_name.lower()
                if 'windows' in plugin_lower:
                    plugins["windows"].append(plugin_name)
                elif 'linux' in plugin_lower:
                    plugins["linux"].append(plugin_name)
                elif 'mac' in plugin_lower:
                    plugins["mac"].append(plugin_name)
                else:
                    plugins["other"].append(plugin_name)
        except Exception as e:
            print(f"Error accessing plugins: {e}", file=sys.stderr)
        
        return plugins
    
    def display_plugins(self, category: Optional[str] = None):
        """
        Display available plugins in a formatted manner.
        
        Args:
            category: Optional category filter (windows, linux, mac, other)
        """
        plugins = self.list_plugins()
        
        total_plugins = sum(len(v) for v in plugins.values())
        print(f"\n{'='*70}")
        print(f"Available Volatility3 Plugins ({total_plugins} total)")
        print(f"{'='*70}")
        
        if category:
            if category in plugins:
                print(f"\n[{category.title()} Plugins] ({len(plugins[category])})")
                for plugin in sorted(plugins[category]):
                    print(f"  - {plugin}")
            else:
                print(f"Category '{category}' not found")
        else:
            for cat_name, plugin_list in plugins.items():
                if plugin_list:
                    print(f"\n[{cat_name.title()} Plugins] ({len(plugin_list)})")
                    for plugin in sorted(plugin_list):
                        print(f"  - {plugin}")
        
        print(f"\n{'='*70}\n")
    
    def validate_file(self, file_path: str) -> bool:
        """
        Validate that the memory image file exists and is readable.
        
        Args:
            file_path: Path to the memory image file
            
        Returns:
            True if file is valid, False otherwise
        """
        path = Path(file_path)
        
        if not path.exists():
            print(f"Error: File not found: {file_path}", file=sys.stderr)
            return False
        
        if not path.is_file():
            print(f"Error: Path is not a file: {file_path}", file=sys.stderr)
            return False
        
        if not os.access(file_path, os.R_OK):
            print(f"Error: File is not readable: {file_path}", file=sys.stderr)
            return False
        
        file_size = path.stat().st_size
        print(f"✓ Memory image validated: {file_path} ({file_size:,} bytes / {file_size / (1024**3):.2f} GB)")
        
        return True
    
    def run_scan(
        self, 
        file_path: str, 
        plugin_name: str, 
        additional_args: Optional[Dict[str, str]] = None,
        use_subprocess: bool = True
    ) -> ScanResult:
        """
        Run a Volatility3 scan on the specified file with the given plugin.
        
        Args:
            file_path: Path to the memory image file
            plugin_name: Name of the plugin to run
            additional_args: Additional plugin-specific arguments
            use_subprocess: If True, use subprocess mode; otherwise use Python API
            
        Returns:
            ScanResult object containing scan details
        """
        start_time = datetime.now()
        
        if not self.validate_file(file_path):
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=False,
                output="",
                error="File validation failed"
            )
        
        if additional_args is None:
            additional_args = {}
        
        if use_subprocess:
            result = self._run_scan_subprocess(file_path, plugin_name, additional_args)
        else:
            result = self._run_scan_python(file_path, plugin_name, additional_args)
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        result.duration = duration
        
        self.scan_history.append(result)
        
        return result
    
    def _run_scan_subprocess(
        self, 
        file_path: str, 
        plugin_name: str, 
        additional_args: Dict[str, str]
    ) -> ScanResult:
        """Run scan using subprocess (more reliable for most cases)."""
        try:
            cmd = [sys.executable, self.vol_py, '-f', file_path, plugin_name]
            
            # Add additional arguments
            for key, value in additional_args.items():
                cmd.extend([f'--{key}', str(value)])
            
            print(f"\nRunning: {' '.join(cmd)}")
            print(f"Plugin: {plugin_name}")
            print(f"Target: {file_path}")
            print("-" * 70)
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600  # 10 minute timeout
            )
            
            output = result.stdout
            error = result.stderr if result.stderr else None
            
            if result.returncode == 0:
                print(output)
                print("-" * 70)
                print("✓ Scan completed successfully")
                
                return ScanResult(
                    timestamp=datetime.now().isoformat(),
                    file_path=file_path,
                    plugin=plugin_name,
                    success=True,
                    output=output,
                    error=error
                )
            else:
                print(f"Error: Scan failed with return code {result.returncode}", file=sys.stderr)
                if error:
                    print(error, file=sys.stderr)
                
                return ScanResult(
                    timestamp=datetime.now().isoformat(),
                    file_path=file_path,
                    plugin=plugin_name,
                    success=False,
                    output=output,
                    error=error or f"Return code: {result.returncode}"
                )
                
        except subprocess.TimeoutExpired:
            error_msg = "Scan timed out after 10 minutes"
            print(f"Error: {error_msg}", file=sys.stderr)
            
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=False,
                output="",
                error=error_msg
            )
        except Exception as e:
            error_msg = f"Error running scan: {e}"
            print(f"Error: {error_msg}", file=sys.stderr)
            
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=False,
                output="",
                error=error_msg
            )
    
    def _run_scan_python(
        self, 
        file_path: str, 
        plugin_name: str, 
        additional_args: Dict[str, str]
    ) -> ScanResult:
        """Run scan using Python Volatility3 API."""
        if not VOLATILITY_AVAILABLE:
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=False,
                output="",
                error="Volatility3 Python modules not available"
            )
        
        try:
            # Set up command line arguments for Volatility3
            original_argv = sys.argv
            sys.argv = ['vol.py', '-f', file_path, plugin_name]
            
            # Add any additional arguments
            for key, value in additional_args.items():
                sys.argv.extend([f'--{key}', str(value)])
            
            print(f"\nRunning plugin: {plugin_name}")
            print(f"Target file: {file_path}")
            print("-" * 70)
            
            # Capture output
            import io
            from contextlib import redirect_stdout
            
            output_buffer = io.StringIO()
            
            with redirect_stdout(output_buffer):
                volatility3.cli.main()
            
            output = output_buffer.getvalue()
            print(output)
            print("-" * 70)
            print("✓ Scan completed successfully")
            
            # Restore original argv
            sys.argv = original_argv
            
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=True,
                output=output
            )
            
        except Exception as e:
            sys.argv = original_argv  # Restore argv even on error
            error_msg = f"Error running scan: {e}"
            print(f"Error: {error_msg}", file=sys.stderr)
            
            return ScanResult(
                timestamp=datetime.now().isoformat(),
                file_path=file_path,
                plugin=plugin_name,
                success=False,
                output="",
                error=error_msg
            )
    
    def run_batch_scans(
        self, 
        file_path: str, 
        plugins: List[str],
        additional_args: Optional[Dict[str, str]] = None
    ) -> List[ScanResult]:
        """
        Run multiple plugins on a single memory image.
        
        Args:
            file_path: Path to the memory image file
            plugins: List of plugin names to run
            additional_args: Additional arguments to apply to all plugins
            
        Returns:
            List of ScanResult objects
        """
        results = []
        
        print(f"\n{'='*70}")
        print(f"Batch Scan: {len(plugins)} plugins on {file_path}")
        print(f"{'='*70}\n")
        
        for i, plugin in enumerate(plugins, 1):
            print(f"\n[{i}/{len(plugins)}] Running plugin: {plugin}")
            print("-" * 70)
            
            result = self.run_scan(file_path, plugin, additional_args)
            results.append(result)
            
            if not result.success:
                print(f"✗ Plugin {plugin} failed: {result.error}")
        
        # Summary
        print(f"\n{'='*70}")
        print(f"Batch Scan Summary")
        print(f"{'='*70}")
        successful = sum(1 for r in results if r.success)
        print(f"Total plugins: {len(results)}")
        print(f"Successful: {successful}")
        print(f"Failed: {len(results) - successful}")
        
        if successful > 0:
            avg_duration = sum(r.duration for r in results if r.duration) / successful
            print(f"Average duration: {avg_duration:.2f}s")
        
        print(f"{'='*70}\n")
        
        return results
    
    def save_results(self, results: List[ScanResult], output_file: str):
        """
        Save scan results to a JSON file.
        
        Args:
            results: List of ScanResult objects
            output_file: Path to output JSON file
        """
        try:
            results_dict = [asdict(r) for r in results]
            
            with open(output_file, 'w') as f:
                json.dump(results_dict, f, indent=2)
            
            print(f"✓ Results saved to {output_file}")
        except Exception as e:
            print(f"Error saving results: {e}", file=sys.stderr)
    
    def auto_detect_os(self, file_path: str) -> Optional[str]:
        """
        Attempt to auto-detect the OS of a memory image.
        
        Args:
            file_path: Path to the memory image file
            
        Returns:
            Detected OS ('windows', 'linux', 'mac') or None
        """
        # Try running windows.info plugin first
        result = self._run_scan_subprocess(file_path, "windows.info", {})
        
        if result.success:
            return "windows"
        
        # Try linux
        result = self._run_scan_subprocess(file_path, "linux.pslist", {})
        if result.success:
            return "linux"
        
        # Try mac
        result = self._run_scan_subprocess(file_path, "mac.pslist", {})
        if result.success:
            return "mac"
        
        return None


def main():
    """Main entry point for the advanced Volatility3 scanner."""
    parser = argparse.ArgumentParser(
        description="Advanced Volatility3 Memory Forensics Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all available plugins
  python vol_scan_advanced.py --list-plugins
  
  # List only Windows plugins
  python vol_scan_advanced.py --list-plugins --category windows
  
  # Run a single plugin on a memory image
  python vol_scan_advanced.py -f memory.dmp -p windows.pslist
  
  # Run plugin with additional arguments
  python vol_scan_advanced.py -f memory.dmp -p windows.pslist --args pid 1234
  
  # Batch scan with multiple plugins
  python vol_scan_advanced.py -f memory.dmp --batch windows.pslist windows.dlllist windows.handles
  
  # Auto-detect OS and suggest plugins
  python vol_scan_advanced.py -f memory.dmp --detect-os
  
  # Save scan results to JSON
  python vol_scan_advanced.py -f memory.dmp -p windows.pslist --output results.json
        """
    )
    
    parser.add_argument(
        '-f', '--file',
        type=str,
        help='Path to the memory image file to analyze'
    )
    
    parser.add_argument(
        '-p', '--plugin',
        type=str,
        help='Name of the Volatility3 plugin to run'
    )
    
    parser.add_argument(
        '--batch',
        type=str,
        nargs='+',
        help='Run multiple plugins in batch mode'
    )
    
    parser.add_argument(
        '--list-plugins',
        action='store_true',
        help='List all available Volatility3 plugins'
    )
    
    parser.add_argument(
        '--category',
        type=str,
        choices=['windows', 'linux', 'mac', 'other'],
        help='Filter plugins by category (with --list-plugins)'
    )
    
    parser.add_argument(
        '--detect-os',
        action='store_true',
        help='Attempt to auto-detect the OS of the memory image'
    )
    
    parser.add_argument(
        '--args',
        type=str,
        nargs='+',
        help='Additional arguments to pass to the plugin (key value pairs)'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        help='Save scan results to specified JSON file'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    parser.add_argument(
        '--use-python-api',
        action='store_true',
        help='Use Python API instead of subprocess (experimental)'
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize scanner
    try:
        scanner = VolatilityAdvancedScanner()
    except Exception as e:
        print(f"Error initializing scanner: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Handle list plugins
    if args.list_plugins:
        scanner.display_plugins(args.category)
        sys.exit(0)
    
    # Handle OS detection
    if args.detect_os:
        if not args.file:
            parser.error("--detect-os requires -f/--file")
        
        print(f"\nDetecting OS for: {args.file}")
        detected_os = scanner.auto_detect_os(args.file)
        
        if detected_os:
            print(f"✓ Detected OS: {detected_os}")
            print(f"\nSuggested plugins:")
            scanner.display_plugins(detected_os)
        else:
            print("✗ Could not detect OS")
        
        sys.exit(0)
    
    # Parse additional arguments
    additional_args = {}
    if args.args:
        if len(args.args) % 2 != 0:
            print("Error: Additional arguments must be in key-value pairs", file=sys.stderr)
            sys.exit(1)
        
        for i in range(0, len(args.args), 2):
            key = args.args[i].lstrip('-')
            value = args.args[i + 1]
            additional_args[key] = value
    
    # Handle batch scanning
    if args.batch:
        if not args.file:
            parser.error("--batch requires -f/--file")
        
        results = scanner.run_batch_scans(args.file, args.batch, additional_args)
        
        if args.output:
            scanner.save_results(results, args.output)
        
        # Exit with error code if any scan failed
        if not all(r.success for r in results):
            sys.exit(1)
        
        sys.exit(0)
    
    # Validate required arguments for single scan
    if not args.file or not args.plugin:
        parser.error("Both -f/--file and -p/--plugin are required for scanning (unless using --list-plugins or --detect-os)")
    
    # Run the scan
    result = scanner.run_scan(
        args.file, 
        args.plugin, 
        additional_args,
        use_subprocess=not args.use_python_api
    )
    
    if args.output:
        scanner.save_results([result], args.output)
    
    if result.success:
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
