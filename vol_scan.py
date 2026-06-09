#!/usr/bin/env python3
"""
Advanced Volatility3 Scanner
A command-line interface for running Volatility3 scans on memory images.
"""

import argparse
import sys
import os
import logging
from pathlib import Path
from typing import List, Optional

# Add Volatility3 to path
VOLATILITY_PATH = r"C:\Users\Digital Forensic\Pictures\volatility3"
sys.path.insert(0, VOLATILITY_PATH)

import volatility3.cli
import volatility3.framework
from volatility3.framework import automagic, configuration, contexts, exceptions
from volatility3.framework.configuration import requirements
from volatility3.cli import text_renderer

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class VolatilityScanner:
    """Advanced wrapper for Volatility3 scanning operations."""
    
    def __init__(self, volatility_path: str = VOLATILITY_PATH):
        self.volatility_path = volatility_path
        self.available_plugins = []
        self._initialize_framework()
        
    def _initialize_framework(self):
        """Initialize the Volatility3 framework."""
        try:
            volatility3.framework.require_interface_version(2, 0, 0)
            logger.info("Volatility3 framework initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize Volatility3 framework: {e}")
            raise
    
    def list_plugins(self) -> List[str]:
        """List all available Volatility3 plugins."""
        import volatility3.plugins
        plugin_list = []
        
        # Try to get plugins from __all__ if available
        if hasattr(volatility3.plugins, '__all__'):
            for plugin_name in volatility3.plugins.__all__:
                plugin_list.append(plugin_name)
        else:
            # Discover plugins by scanning the plugins directory
            plugins_path = os.path.join(self.volatility_path, 'volatility3', 'plugins')
            if os.path.exists(plugins_path):
                for category in os.listdir(plugins_path):
                    category_path = os.path.join(plugins_path, category)
                    if os.path.isdir(category_path) and not category.startswith('_'):
                        for file in os.listdir(category_path):
                            if file.endswith('.py') and not file.startswith('_'):
                                plugin_name = f"{category}.{file[:-3]}"
                                plugin_list.append(plugin_name)
            
            # Also try to import common plugin modules
            try:
                import volatility3.plugins.windows
                import volatility3.plugins.linux
                import volatility3.plugins.mac
                # Add manually discovered common plugins
                common_plugins = [
                    "windows.pslist", "windows.pstree", "windows.dlllist", "windows.handles",
                    "windows.cmdline", "windows.network", "windows.netscan", "windows.registry",
                    "windows.malfind", "windows.services", "windows.svcscan", "windows.info",
                    "linux.pslist", "linux.pstree", "linux.bash", "linux.lsmod", "linux.lsof",
                    "mac.pslist", "mac.pstree", "mac.bash", "mac.ifconfig", "mac.netstat"
                ]
                for plugin in common_plugins:
                    if plugin not in plugin_list:
                        plugin_list.append(plugin)
            except ImportError:
                pass
            
        self.available_plugins = sorted(set(plugin_list))  # Remove duplicates
        return self.available_plugins
    
    def display_plugins(self):
        """Display available plugins in a formatted manner."""
        plugins = self.list_plugins()
        
        if not plugins:
            print("No plugins found.")
            return
        
        print(f"\n{'='*60}")
        print(f"Available Volatility3 Plugins ({len(plugins)} total)")
        print(f"{'='*60}")
        
        # Categorize plugins by OS
        windows_plugins = [p for p in plugins if 'windows' in p.lower()]
        linux_plugins = [p for p in plugins if 'linux' in p.lower()]
        mac_plugins = [p for p in plugins if 'mac' in p.lower()]
        other_plugins = [p for p in plugins if p not in windows_plugins + linux_plugins + mac_plugins]
        
        if windows_plugins:
            print(f"\n[Windows Plugins] ({len(windows_plugins)})")
            for plugin in sorted(windows_plugins):
                print(f"  - {plugin}")
        
        if linux_plugins:
            print(f"\n[Linux Plugins] ({len(linux_plugins)})")
            for plugin in sorted(linux_plugins):
                print(f"  - {plugin}")
        
        if mac_plugins:
            print(f"\n[Mac Plugins] ({len(mac_plugins)})")
            for plugin in sorted(mac_plugins):
                print(f"  - {plugin}")
        
        if other_plugins:
            print(f"\n[Other Plugins] ({len(other_plugins)})")
            for plugin in sorted(other_plugins):
                print(f"  - {plugin}")
        
        print(f"\n{'='*60}\n")
    
    def validate_file(self, file_path: str) -> bool:
        """Validate that the memory image file exists and is readable."""
        path = Path(file_path)
        
        if not path.exists():
            logger.error(f"File not found: {file_path}")
            return False
        
        if not path.is_file():
            logger.error(f"Path is not a file: {file_path}")
            return False
        
        if not os.access(file_path, os.R_OK):
            logger.error(f"File is not readable: {file_path}")
            return False
        
        file_size = path.stat().st_size
        logger.info(f"Memory image validated: {file_path} ({file_size:,} bytes)")
        
        return True
    
    def run_scan(self, file_path: str, plugin_name: str, additional_args: Optional[dict] = None) -> bool:
        """
        Run a Volatility3 scan on the specified file with the given plugin.
        
        Args:
            file_path: Path to the memory image file
            plugin_name: Name of the plugin to run
            additional_args: Additional plugin-specific arguments
            
        Returns:
            True if scan completed successfully, False otherwise
        """
        if not self.validate_file(file_path):
            return False
        
        if additional_args is None:
            additional_args = {}
        
        try:
            # Set up command line arguments for Volatility3
            original_argv = sys.argv
            sys.argv = [
                'vol.py',
                '-f', file_path,
                plugin_name
            ]
            
            # Add any additional arguments
            for key, value in additional_args.items():
                sys.argv.extend([f'--{key}', str(value)])
            
            logger.info(f"Running plugin: {plugin_name}")
            logger.info(f"Target file: {file_path}")
            
            # Run the Volatility3 CLI
            volatility3.cli.main()
            
            # Restore original argv
            sys.argv = original_argv
            
            logger.info("Scan completed successfully")
            return True
            
        except exceptions.UnsatisfiedException as e:
            logger.error(f"Plugin requirements not satisfied: {e}")
            return False
        except Exception as e:
            logger.error(f"Error running scan: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def get_plugin_info(self, plugin_name: str) -> dict:
        """Get information about a specific plugin."""
        try:
            import volatility3.plugins
            plugin_class = getattr(volatility3.plugins, plugin_name, None)
            
            if plugin_class is None:
                return {"error": f"Plugin '{plugin_name}' not found"}
            
            info = {
                "name": plugin_name,
                "doc": plugin_class.__doc__ if plugin_class.__doc__ else "No documentation available"
            }
            
            return info
        except Exception as e:
            return {"error": str(e)}


def main():
    """Main entry point for the Volatility3 scanner."""
    parser = argparse.ArgumentParser(
        description="Advanced Volatility3 Memory Forensics Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all available plugins
  python vol_scan.py --list-plugins
  
  # Run a specific plugin on a memory image
  python vol_scan.py -f memory.dmp -p windows.pslist
  
  # Run with additional plugin arguments
  python vol_scan.py -f memory.dmp -p windows.pslist --pid 1234
  
  # Get plugin information
  python vol_scan.py --plugin-info windows.pslist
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
        '--list-plugins',
        action='store_true',
        help='List all available Volatility3 plugins'
    )
    
    parser.add_argument(
        '--plugin-info',
        type=str,
        metavar='PLUGIN',
        help='Display information about a specific plugin'
    )
    
    parser.add_argument(
        '--additional-args',
        type=str,
        nargs='*',
        help='Additional arguments to pass to the plugin (key value pairs)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Initialize scanner
    try:
        scanner = VolatilityScanner()
    except Exception as e:
        print(f"Error initializing scanner: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Handle list plugins
    if args.list_plugins:
        scanner.display_plugins()
        sys.exit(0)
    
    # Handle plugin info
    if args.plugin_info:
        info = scanner.get_plugin_info(args.plugin_info)
        if "error" in info:
            print(f"Error: {info['error']}", file=sys.stderr)
            sys.exit(1)
        else:
            print(f"\nPlugin: {info['name']}")
            print(f"Documentation: {info['doc']}\n")
        sys.exit(0)
    
    # Validate required arguments for scanning
    if not args.file or not args.plugin:
        parser.error("Both -f/--file and -p/--plugin are required for scanning (unless using --list-plugins)")
    
    # Parse additional arguments
    additional_args = {}
    if args.additional_args:
        if len(args.additional_args) % 2 != 0:
            print("Error: Additional arguments must be in key-value pairs", file=sys.stderr)
            sys.exit(1)
        
        for i in range(0, len(args.additional_args), 2):
            key = args.additional_args[i].lstrip('-')
            value = args.additional_args[i + 1]
            additional_args[key] = value
    
    # Run the scan
    success = scanner.run_scan(args.file, args.plugin, additional_args)
    
    if success:
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
