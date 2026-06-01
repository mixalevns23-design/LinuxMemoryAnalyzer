#!/usr/bin/env python3
"""
LinuxMemoryAnalyzer (LMA) - Automated Linux Memory Forensics Tool
Author: Nikita Mikhalev
Course Project, Yanka Kupala State University
Version: 1.0.0
"""

import argparse
import sys
import os
import subprocess
from datetime import datetime


def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='LinuxMemoryAnalyzer - Automated Linux Memory Forensics Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python lma.py -f dump.lime -v 6.17.0-19-generic
  python lma.py -f memory.raw -v 5.4.0-generic -o report.txt
  python lma.py -f dump.lime -v 6.17.0-19-generic --quick
        """
    )
    
    # Required arguments
    required = parser.add_argument_group('required arguments')
    required.add_argument('-f', '--file', required=True,
                         help='Path to memory dump file (.raw, .lime, .dump)')
    required.add_argument('-v', '--kernel-version', required=True,
                         help='Kernel version (e.g., 6.17.0-19-generic)')
    
    # Optional arguments
    parser.add_argument('-o', '--output', metavar='FILE',
                       help='Output report file (default: stdout)')
    parser.add_argument('--quick', action='store_true',
                       help='Quick analysis mode (basic plugins only)')
    parser.add_argument('--verbose', '-V', action='store_true',
                       help='Verbose output')
    parser.add_argument('--version', action='version',
                       version='LinuxMemoryAnalyzer v1.0.0')
    
    return parser.parse_args()


def check_volatility():
    """Check if Volatility 3 is installed"""
    # Method 1: Try Python import
    try:
        import volatility3
        return True, "Volatility 3 found (Python module)"
    except ImportError as e:
        print(f"    [DEBUG] Import failed: {e}")
    
    # Method 2: Try vol command
    try:
        result = subprocess.run(['vol', '--help'], 
                              capture_output=True, 
                              text=True, 
                              timeout=5)
        if result.returncode == 0:
            return True, "Volatility 3 found (vol command)"
    except FileNotFoundError:
        print("    [DEBUG] 'vol' command not found in PATH")
    except Exception as e:
        print(f"    [DEBUG] vol command error: {e}")
    
    # Method 3: Try python -m volatility3
    try:
        result = subprocess.run(['python', '-m', 'volatility3.cli.vol', '--help'], 
                              capture_output=True, 
                              text=True, 
                              timeout=5)
        if result.returncode == 0:
            return True, "Volatility 3 found (python -m)"
    except Exception as e:
        print(f"    [DEBUG] python -m failed: {e}")
    
    return False, "Volatility 3 not found"  

def run_volatility_plugin(dump_file, plugin, kernel_version=None):
    """Run a Volatility 3 plugin"""
    
    # Method 1: Try using 'vol' command (most reliable)
    try:
        cmd = ['vol', '-f', dump_file, plugin]
        result = subprocess.run(cmd, 
                              capture_output=True, 
                              text=True, 
                              timeout=300)
        if result.returncode == 0:
            return True, result.stdout
        else:
            return False, result.stderr
    except FileNotFoundError:
        print("    [DEBUG] 'vol' command not found, trying alternative...")
    except Exception as e:
        print(f"    [DEBUG] vol command error: {e}")
    
    # Method 2: Try python -m volatility3.cli
    try:
        cmd = ['python', '-m', 'volatility3.cli', '-f', dump_file, plugin]
        result = subprocess.run(cmd, 
                              capture_output=True, 
                              text=True, 
                              timeout=300)
        if result.returncode == 0:
            return True, result.stdout
        else:
            return False, result.stderr
    except Exception as e:
        return False, f"Failed to run volatility3: {str(e)}"


def analyze_processes(dump_file):
    """Analyze processes using linux.pslist"""
    print("\n[1/4] Extracting process list...")
    success, output = run_volatility_plugin(dump_file, 'linux.pslist')
    
    if success:
        # Count processes (skip header lines)
        lines = [l for l in output.strip().split('\n') if l.strip() and not l.startswith('####')]
        print(f"    ✓ Found {len(lines)} processes")
        return True, lines
    else:
        print(f"    ✗ Error: {output}")
        return False, []


def analyze_bash_history(dump_file):
    """Extract bash history using linux.bash"""
    print("\n[2/4] Extracting bash history...")
    success, output = run_volatility_plugin(dump_file, 'linux.bash')
    
    if success:
        lines = [l for l in output.strip().split('\n') if l.strip() and not l.startswith('####')]
        print(f"    ✓ Found {len(lines)} commands")
        
        # Check for suspicious commands
        suspicious = []
        for line in lines:
            if any(pattern in line.lower() for pattern in ['wget', 'curl', 'chmod', 'base64', 'nc ']):
                suspicious.append(line)
        
        if suspicious:
            print(f"    ⚠️  Found {len(suspicious)} suspicious commands")
        
        return True, {'all': lines, 'suspicious': suspicious}
    else:
        print(f"    ✗ Error: {output}")
        return False, {}


def analyze_network(dump_file):
    """Analyze network connections using linux.netstat"""
    print("\n[3/4] Extracting network connections...")
    success, output = run_volatility_plugin(dump_file, 'linux.netstat')
    
    if success:
        lines = [l for l in output.strip().split('\n') if l.strip() and not l.startswith('####')]
        print(f"    ✓ Found {len(lines)} connections")
        return True, lines
    else:
        print(f"    ✗ Error: {output}")
        return False, []


def analyze_modules(dump_file):
    """Analyze kernel modules using linux.lsmod"""
    print("\n[4/4] Extracting loaded modules...")
    success, output = run_volatility_plugin(dump_file, 'linux.lsmod')
    
    if success:
        lines = [l for l in output.strip().split('\n') if l.strip() and not l.startswith('####')]
        print(f"    ✓ Found {len(lines)} modules")
        return True, lines
    else:
        print(f"    ✗ Error: {output}")
        return False, []


def generate_report(results, output_file=None):
    """Generate analysis report"""
    report = []
    
    report.append("=" * 80)
    report.append(" " * 20 + "LINUX MEMORY ANALYZER - FORENSIC REPORT")
    report.append("=" * 80)
    report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append("")
    
    # Processes
    if 'processes' in results and results['processes'][0]:
        report.append("-" * 80)
        report.append("PROCESSES")
        report.append("-" * 80)
        for line in results['processes'][1][:10]:  # Show first 10
            report.append(line)
        if len(results['processes'][1]) > 10:
            report.append(f"... and {len(results['processes'][1]) - 10} more")
        report.append("")
    
    # Bash History
    if 'bash' in results and results['bash'][0]:
        report.append("-" * 80)
        report.append("BASH HISTORY")
        report.append("-" * 80)
        for line in results['bash'][1]['all'][:10]:  # Show first 10
            report.append(line)
        
        if results['bash'][1].get('suspicious'):
            report.append("")
            report.append("⚠️  SUSPICIOUS COMMANDS:")
            for line in results['bash'][1]['suspicious']:
                report.append(f"    {line}")
        report.append("")
    
    # Network
    if 'network' in results and results['network'][0]:
        report.append("-" * 80)
        report.append("NETWORK CONNECTIONS")
        report.append("-" * 80)
        for line in results['network'][1][:10]:
            report.append(line)
        report.append("")
    
    # Modules
    if 'modules' in results and results['modules'][0]:
        report.append("-" * 80)
        report.append("LOADED MODULES")
        report.append("-" * 80)
        for line in results['modules'][1][:10]:
            report.append(line)
        report.append("")
    
    # Summary
    report.append("=" * 80)
    report.append("SUMMARY")
    report.append("=" * 80)
    
    proc_count = len(results.get('processes', [False, []])[1])
    bash_count = len(results.get('bash', [False, {'all': []}])[1].get('all', []))
    suspicious_count = len(results.get('bash', [False, {'suspicious': []}])[1].get('suspicious', []))
    
    report.append(f"Total processes: {proc_count}")
    report.append(f"Total bash commands: {bash_count}")
    report.append(f"Suspicious commands: {suspicious_count}")
    report.append("")
    
    if suspicious_count > 0:
        report.append("⚠️  RECOMMENDATION: Manual review required for suspicious commands")
    else:
        report.append("✓ No obvious indicators of compromise found")
    
    report.append("=" * 80)
    
    report_text = '\n'.join(report)
    
    if output_file:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report_text)
        print(f"\n✓ Report saved to: {output_file}")
    else:
        print("\n" + report_text)


def main():
    """Main entry point"""
    args = parse_arguments()
    
    # Print banner
    print("=" * 70)
    print(" " * 15 + "LINUX MEMORY ANALYZER v1.0.0")
    print(" " * 18 + "Automated Forensics Tool")
    print("=" * 70)
    print(f"[*] Dump file: {args.file}")
    print(f"[*] Kernel version: {args.kernel_version}")
    print(f"[*] Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 70)
    
    # Check Volatility
    print("\n[*] Checking dependencies...")
    vol_ok, vol_msg = check_volatility()
    if not vol_ok:
        print(f"    ✗ Error: {vol_msg}")
        print("    Please install Volatility 3: pip install volatility3")
        sys.exit(1)
    print(f"    ✓ {vol_msg}")
    
    # Check if dump file exists
    if not os.path.exists(args.file):
        print(f"\n✗ Error: Dump file not found: {args.file}")
        sys.exit(1)
    
    # Run analysis
    results = {}
    
    try:
        # Analyze processes
        results['processes'] = analyze_processes(args.file)
        
        # Analyze bash history
        results['bash'] = analyze_bash_history(args.file)
        
        # Analyze network (unless quick mode)
        if not args.quick:
            results['network'] = analyze_network(args.file)
        else:
            print("\n[3/4] Skipping network analysis (quick mode)")
            results['network'] = (False, [])
        
        # Analyze modules (unless quick mode)
        if not args.quick:
            results['modules'] = analyze_modules(args.file)
        else:
            print("\n[4/4] Skipping module analysis (quick mode)")
            results['modules'] = (False, [])
        
        # Generate report
        print("\n" + "=" * 70)
        generate_report(results, args.output)
        
        print(f"\n[*] Analysis completed at: {datetime.now().strftime('%H:%M:%S')}")
        print("=" * 70)
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Analysis interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ Error: {str(e)}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()