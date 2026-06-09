#!/usr/bin/env python3
"""
Interactive Volatility3 Scanner
Menu-driven interface for running Volatility3 scans.
"""

import sys
import os
from pathlib import Path

# Add Volatility3 to path
VOLATILITY_PATH = r"C:\Users\Digital Forensic\Pictures\volatility3"
sys.path.insert(0, VOLATILITY_PATH)

try:
    from vol_scan_advanced import VolatilityAdvancedScanner
    SCANNER_AVAILABLE = True
except ImportError:
    SCANNER_AVAILABLE = False
    print("Warning: Advanced scanner not available", file=sys.stderr)


class InteractiveMenu:
    """Interactive menu for Volatility3 scanning."""
    
    def __init__(self):
        self.current_file = None
        self.scanner = VolatilityAdvancedScanner() if SCANNER_AVAILABLE else None
        self.scan_history = []
    
    def display_banner(self):
        """Display the welcome banner."""
        print("\n" + "="*70)
        print(" "*20 + "Volatility3 Scanner")
        print(" "*15 + "Interactive Memory Forensics Tool")
        print("="*70 + "\n")
    
    def display_main_menu(self):
        """Display the main menu options."""
        print("Main Menu:")
        print("1. Set Memory Image File")
        print("2. List Available Plugins")
        print("3. Run Single Plugin Scan")
        print("4. Run Batch Scan")
        print("5. Auto-Detect OS")
        print("6. View Scan History")
        print("7. Exit")
        print()
    
    def set_memory_file(self):
        """Set the memory image file path."""
        print("\n--- Set Memory Image File ---")
        if self.current_file:
            print(f"Current file: {self.current_file}")
        
        file_path = input("Enter path to memory image file (or press Enter to keep current): ").strip()
        
        if file_path:
            if self.scanner and self.scanner.validate_file(file_path):
                self.current_file = file_path
                print(f"✓ File set: {self.current_file}")
            else:
                print("✗ Invalid file path")
        elif self.current_file:
            print(f"Keeping current file: {self.current_file}")
        else:
            print("✗ No file set")
    
    def list_plugins_menu(self):
        """Display plugin listing options."""
        print("\n--- Plugin Listing ---")
        print("1. All Plugins")
        print("2. Windows Plugins")
        print("3. Linux Plugins")
        print("4. Mac Plugins")
        print("5. Back to Main Menu")
        
        choice = input("Select option: ").strip()
        
        if choice == "1":
            if self.scanner:
                self.scanner.display_plugins()
            else:
                print("Scanner not available")
        elif choice == "2":
            if self.scanner:
                self.scanner.display_plugins("windows")
            else:
                print("Scanner not available")
        elif choice == "3":
            if self.scanner:
                self.scanner.display_plugins("linux")
            else:
                print("Scanner not available")
        elif choice == "4":
            if self.scanner:
                self.scanner.display_plugins("mac")
            else:
                print("Scanner not available")
        elif choice == "5":
            return
        else:
            print("Invalid choice")
    
    def run_single_scan(self):
        """Run a single plugin scan."""
        print("\n--- Single Plugin Scan ---")
        
        if not self.current_file:
            print("No memory file set. Please set a file first (Option 1).")
            return
        
        plugin = input("Enter plugin name (e.g., windows.pslist): ").strip()
        
        if not plugin:
            print("No plugin specified")
            return
        
        # Ask for additional arguments
        add_args = input("Additional arguments? (y/n): ").strip().lower()
        additional_args = {}
        
        if add_args == 'y':
            while True:
                arg_name = input("Argument name (or press Enter to finish): ").strip()
                if not arg_name:
                    break
                arg_value = input(f"Value for {arg_name}: ").strip()
                additional_args[arg_name] = arg_value
        
        # Ask for output file
        save_output = input("Save results to file? (y/n): ").strip().lower()
        output_file = None
        
        if save_output == 'y':
            output_file = input("Output file path: ").strip()
        
        # Run the scan
        print(f"\nRunning scan...")
        print(f"File: {self.current_file}")
        print(f"Plugin: {plugin}")
        print("-" * 70)
        
        if self.scanner:
            result = self.scanner.run_scan(self.current_file, plugin, additional_args)
            self.scan_history.append(result)
            
            if output_file and result.success:
                self.scanner.save_results([result], output_file)
        else:
            print("Scanner not available")
    
    def run_batch_scan(self):
        """Run a batch scan with multiple plugins."""
        print("\n--- Batch Scan ---")
        
        if not self.current_file:
            print("No memory file set. Please set a file first (Option 1).")
            return
        
        print("Enter plugin names (one per line, empty line to finish):")
        plugins = []
        while True:
            plugin = input(f"Plugin {len(plugins) + 1}: ").strip()
            if not plugin:
                break
            plugins.append(plugin)
        
        if not plugins:
            print("No plugins specified")
            return
        
        print(f"\nWill run {len(plugins)} plugins:")
        for plugin in plugins:
            print(f"  - {plugin}")
        
        confirm = input("\nProceed? (y/n): ").strip().lower()
        if confirm != 'y':
            print("Batch scan cancelled")
            return
        
        # Ask for output file
        save_output = input("Save results to file? (y/n): ").strip().lower()
        output_file = None
        
        if save_output == 'y':
            output_file = input("Output file path: ").strip()
        
        # Run the batch scan
        print(f"\nRunning batch scan...")
        print("-" * 70)
        
        if self.scanner:
            results = self.scanner.run_batch_scans(self.current_file, plugins)
            self.scan_history.extend(results)
            
            if output_file:
                self.scanner.save_results(results, output_file)
        else:
            print("Scanner not available")
    
    def auto_detect_os(self):
        """Auto-detect the OS of the memory image."""
        print("\n--- Auto-Detect OS ---")
        
        if not self.current_file:
            print("No memory file set. Please set a file first (Option 1).")
            return
        
        if not self.scanner:
            print("Scanner not available")
            return
        
        print(f"Detecting OS for: {self.current_file}")
        detected_os = self.scanner.auto_detect_os(self.current_file)
        
        if detected_os:
            print(f"✓ Detected OS: {detected_os}")
            print(f"\nSuggested plugins:")
            self.scanner.display_plugins(detected_os)
        else:
            print("✗ Could not detect OS")
    
    def view_history(self):
        """View scan history."""
        print("\n--- Scan History ---")
        
        if not self.scan_history:
            print("No scans performed yet")
            return
        
        for i, result in enumerate(self.scan_history, 1):
            status = "✓" if result.success else "✗"
            print(f"{i}. {status} {result.plugin} on {Path(result.file_path).name}")
            print(f"   Time: {result.timestamp}")
            if result.duration:
                print(f"   Duration: {result.duration:.2f}s")
            if not result.success and result.error:
                print(f"   Error: {result.error}")
            print()
    
    def run(self):
        """Run the interactive menu."""
        self.display_banner()
        
        while True:
            self.display_main_menu()
            choice = input("Select option: ").strip()
            
            if choice == "1":
                self.set_memory_file()
            elif choice == "2":
                self.list_plugins_menu()
            elif choice == "3":
                self.run_single_scan()
            elif choice == "4":
                self.run_batch_scan()
            elif choice == "5":
                self.auto_detect_os()
            elif choice == "6":
                self.view_history()
            elif choice == "7":
                print("\nThank you for using Volatility3 Scanner!")
                break
            else:
                print("Invalid choice. Please try again.")
            
            input("\nPress Enter to continue...")


def main():
    """Main entry point."""
    try:
        menu = InteractiveMenu()
        menu.run()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
