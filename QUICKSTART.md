# Volatility3 Scanner - Quick Start Guide

## Getting Started in 3 Steps

### Step 1: List Available Plugins
```bash
python vol_scan_advanced.py --list-plugins
```

### Step 2: Run a Basic Scan
```bash
python vol_scan_advanced.py -f your_memory_image.dmp -p windows.pslist
```

### Step 3: Explore More Features
```bash
# Auto-detect OS
python vol_scan_advanced.py -f your_memory_image.dmp --detect-os

# Batch scan multiple plugins
python vol_scan_advanced.py -f your_memory_image.dmp --batch windows.pslist windows.dlllist windows.handles

# Save results
python vol_scan_advanced.py -f your_memory_image.dmp -p windows.pslist --output results.json
```

## Common Use Cases

### 1. Initial Memory Image Analysis
```bash
# Detect OS first
python vol_scan_advanced.py -f memory.dmp --detect-os

# Get system information
python vol_scan_advanced.py -f memory.dmp -p windows.info

# List processes
python vol_scan_advanced.py -f memory.dmp -p windows.pslist
```

### 2. Process Investigation
```bash
# View process tree
python vol_scan_advanced.py -f memory.dmp -p windows.pstree

# Check specific process (replace 1234 with PID)
python vol_scan_advanced.py -f memory.dmp -p windows.dlllist --args pid 1234

# View command lines
python vol_scan_advanced.py -f memory.dmp -p windows.cmdline
```

### 3. Network Analysis
```bash
# Network connections
python vol_scan_advanced.py -f memory.dmp -p windows.netscan

# Alternative network scan
python vol_scan_advanced.py -f memory.dmp -p windows.network
```

### 4. Malware Detection
```bash
# Find injected code
python vol_scan_advanced.py -f memory.dmp -p windows.malfind

# Check for suspicious DLLs
python vol_scan_advanced.py -f memory.dmp -p windows.dlllist

# Scan for rootkits
python vol_scan_advanced.py -f memory.dmp -p windows.driverscan
```

### 5. Registry Analysis
```bash
# Registry keys
python vol_scan_advanced.py -f memory.dmp -p windows.registry.keys

# Registry values
python vol_scan_advanced.py -f memory.dmp -p windows.registry.values

# Dump password hashes
python vol_scan_advanced.py -f memory.dmp -p windows.hashdump
```

### 6. Comprehensive Batch Analysis
```bash
# Windows comprehensive scan
python vol_scan_advanced.py -f memory.dmp --batch windows.info windows.pslist windows.pstree windows.dlllist windows.handles windows.network windows.malfind --output full_analysis.json

# Linux comprehensive scan
python vol_scan_advanced.py -f linux.mem --batch linux.pslist linux.bash linux.lsmod linux.netstat --output linux_analysis.json
```

## Windows Batch File Usage

For easier usage on Windows, use the provided batch file:

```bash
vol_scan.bat --list-plugins
vol_scan.bat -f memory.dmp -p windows.pslist
vol_scan.bat -f memory.dmp --batch windows.pslist windows.dlllist
```

## File Paths

- Volatility3: `C:\Users\Digital Forensic\Pictures\volatility3`
- Scanner scripts: `C:\Users\Digital Forensic\Pictures\vol_cmd`

## Troubleshooting Quick Fixes

**Issue**: "Volatility3 not found"
**Fix**: Ensure Volatility3 is at the correct path

**Issue**: Plugin not found
**Fix**: Check exact plugin name with `--list-plugins`

**Issue**: Scan is slow
**Fix**: Large memory images take time; be patient

**Issue**: Scan fails
**Fix**: Try `--use-python-api` flag for alternative mode

## Tips

1. Always start with `--detect-os` to identify the memory image type
2. Use batch mode for comprehensive analysis
3. Save results with `--output` for later analysis
4. Use `--list-plugins --category <os>` to find OS-specific plugins
5. Check the full README.md for detailed documentation

## Support Files

- `vol_scan.py` - Basic scanner
- `vol_scan_advanced.py` - Advanced scanner with more features
- `vol_scan.bat` - Windows batch wrapper
- `requirements.txt` - Python dependencies
- `README.md` - Full documentation
- `QUICKSTART.md` - This file
