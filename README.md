# Volatility3 Command-Line Scanner

Advanced Python command-line tools for running Volatility3 memory forensics scans on memory images.

## Features

- **Basic Scanner (`vol_scan.py`)**: Simple interface for running Volatility3 scans
- **Advanced Scanner (`vol_scan_advanced.py`)**: Enhanced features including:
  - Batch processing of multiple plugins
  - OS auto-detection
  - Result export to JSON
  - Progress tracking
  - Comprehensive error handling
  - Plugin categorization (Windows, Linux, Mac)
  - Both subprocess and Python API modes

## Requirements

- Python 3.7+
- Volatility3 installed at `C:\Users\Digital Forensic\Pictures\volatility3`
- Memory image files (`.dmp`, `.raw`, `.mem`, etc.)

## Installation

1. Clone or download this repository to `C:\Users\Digital Forensic\Pictures\vol_cmd`

2. Ensure Volatility3 is installed at the specified path

3. (Optional) Install additional dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Basic Scanner (`vol_scan.py`)

#### List all available plugins:
```bash
python vol_scan.py --list-plugins
```

#### Get information about a specific plugin:
```bash
python vol_scan.py --plugin-info windows.pslist
```

#### Run a basic scan:
```bash
python vol_scan.py -f memory.dmp -p windows.pslist
```

#### Run with additional plugin arguments:
```bash
python vol_scan.py -f memory.dmp -p windows.pslist --args pid 1234
```

#### Enable verbose output:
```bash
python vol_scan.py -f memory.dmp -p windows.pslist -v
```

### Advanced Scanner (`vol_scan_advanced.py`)

#### List all available plugins:
```bash
python vol_scan_advanced.py --list-plugins
```

#### List plugins by category:
```bash
python vol_scan_advanced.py --list-plugins --category windows
python vol_scan_advanced.py --list-plugins --category linux
python vol_scan_advanced.py --list-plugins --category mac
```

#### Auto-detect OS of a memory image:
```bash
python vol_scan_advanced.py -f memory.dmp --detect-os
```

#### Run a single plugin:
```bash
python vol_scan_advanced.py -f memory.dmp -p windows.pslist
```

#### Run plugin with additional arguments:
```bash
python vol_scan_advanced.py -f memory.dmp -p windows.pslist --args pid 1234
```

#### Batch scan with multiple plugins:
```bash
python vol_scan_advanced.py -f memory.dmp --batch windows.pslist windows.dlllist windows.handles
```

#### Save results to JSON:
```bash
python vol_scan_advanced.py -f memory.dmp -p windows.pslist --output results.json
```

#### Use Python API instead of subprocess (experimental):
```bash
python vol_scan_advanced.py -f memory.dmp -p windows.pslist --use-python-api
```

#### Enable verbose output:
```bash
python vol_scan_advanced.py -f memory.dmp -p windows.pslist -v
```

## Common Volatility3 Plugins

### Windows Plugins
- `windows.pslist` - List running processes
- `windows.pstree` - Show process tree
- `windows.dlllist` - List DLLs loaded by processes
- `windows.handles` - List process handles
- `windows.cmdline` - Display process command lines
- `windows.network` - List network connections
- `windows.netscan` - Scan for network connections
- `windows.registry.*` - Registry analysis
- `windows.malfind` - Find injected code
- `windows.services` - List services
- `windows.svcscan` - Scan for services

### Linux Plugins
- `linux.pslist` - List running processes
- `linux.pstree` - Show process tree
- `linux.bash` - Recover bash history
- `linux.lsmod` - List kernel modules
- `linux.lsof` - List open files
- `linux.netstat` - Network connections
- `linux.ifconfig` - Network interfaces
- `linux.mount` - Mounted filesystems

### Mac Plugins
- `mac.pslist` - List running processes
- `mac.pstree` - Show process tree
- `mac.bash` - Recover bash history
- `mac.ifconfig` - Network interfaces
- `mac.netstat` - Network connections
- `mac.malfind` - Find injected code

## Examples

### Complete memory analysis workflow:
```bash
# 1. Detect OS
python vol_scan_advanced.py -f memory.dmp --detect-os

# 2. Run initial recon
python vol_scan_advanced.py -f memory.dmp -p windows.info

# 3. List processes
python vol_scan_advanced.py -f memory.dmp -p windows.pslist

# 4. Batch scan for common artifacts
python vol_scan_advanced.py -f memory.dmp --batch windows.pslist windows.dlllist windows.handles windows.network --output analysis_results.json

# 5. Investigate specific process
python vol_scan_advanced.py -f memory.dmp -p windows.dlllist --args pid 1234
```

### Linux memory analysis:
```bash
# List plugins
python vol_scan_advanced.py --list-plugins --category linux

# Run analysis
python vol_scan_advanced.py -f linux.mem -p linux.pslist
python vol_scan_advanced.py -f linux.mem --batch linux.pslist linux.bash linux.lsmod linux.netstat
```

## Troubleshooting

### "Volatility3 not found" error:
- Ensure Volatility3 is installed at `C:\Users\Digital Forensic\Pictures\volatility3`
- Check that `vol.py` exists in that directory

### Plugin not found:
- Use `--list-plugins` to see available plugins
- Check plugin name syntax (e.g., `windows.pslist` not `pslist`)

### Scan fails or times out:
- Large memory images may take longer to process
- Check file permissions and accessibility
- Verify the memory image is not corrupted
- Try with `--use-python-api` flag for alternative execution mode

### OS detection fails:
- The memory image may be corrupted or unsupported
- Try running OS-specific plugins manually
- Verify the memory image format is supported by Volatility3

## Output Files

When using `--output results.json`, the output JSON file contains:

```json
[
  {
    "timestamp": "2025-01-15T10:30:00.123456",
    "file_path": "memory.dmp",
    "plugin": "windows.pslist",
    "success": true,
    "output": "Plugin output text...",
    "error": null,
    "duration": 2.5
  }
]
```

## Notes

- The advanced scanner uses subprocess mode by default for better compatibility
- Python API mode (`--use-python-api`) is experimental and may have limitations
- Large memory images (>8GB) may require significant RAM and processing time
- Some plugins may require additional symbols or configuration
- Always run scans with appropriate permissions for the memory image file

## License

This tool is provided as-is for memory forensics and security research purposes. Volatility3 is licensed under the Volatility Software License 1.0.

## Support

For issues with Volatility3 itself, refer to:
- https://github.com/volatilityfoundation/volatility3
- https://www.volatilityfoundation.org/

For issues with this scanner tool, check the error messages and ensure all paths and dependencies are correctly configured.
