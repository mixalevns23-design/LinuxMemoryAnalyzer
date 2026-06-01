"""
YARA Scanner Module for LinuxMemoryAnalyzer
Detects malware patterns, reverse shells, and suspicious code
"""

import yara
import os
from typing import List, Dict, Any
from datetime import datetime


class YaraScanner:
    """YARA rule scanner for memory analysis"""
    
    def __init__(self, rules_path: str = None):
        self.rules = None
        self.results = []
        
        # Default rules if none provided
        if rules_path is None:
            self.rules = self._compile_default_rules()
        else:
            self._load_rules(rules_path)
    
    def _compile_default_rules(self):
        """Compile default YARA rules for Linux forensics"""
        rules_source = '''
rule Linux_Reverse_Shell_Common {
    meta:
        description = "Detects common netcat reverse shell patterns in memory"
        author = "LinuxMemoryAnalyzer"
        severity = "high"
    strings:
        $nc_e = "nc -e /bin/sh" ascii
        $nc_ep = "nc -e /bin/bash" ascii
        $dev_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i >& /dev/tcp/" ascii
        $python_rev = "python -c 'import socket,subprocess,os" ascii nocase
        $perl_rev = "perl -e 'use Socket" ascii nocase
        $php_rev = "php -r '$sock=fsockopen" ascii nocase
    condition:
        any of them
}

rule Linux_Suspicious_Commands {
    meta:
        description = "Detects suspicious command patterns in bash history"
        severity = "medium"
    strings:
        $wget = "wget http" ascii nocase
        $curl = "curl http" ascii nocase
        $chmod = "chmod +x" ascii
        $base64_d = "base64 -d" ascii
        $eval = "eval $(" ascii
        $wget_pipe = "wget -O -" ascii
        $curl_pipe = "curl | sh" ascii nocase
        $curl_bash = "curl | bash" ascii nocase
    condition:
        any of them
}

rule Linux_C2_Indicators {
    meta:
        description = "Detects potential C2 communication patterns"
        severity = "high"
    strings:
        $beacon = "beacon" ascii nocase
        $callback = "callback" ascii nocase
        $c2_server = "c2server" ascii nocase
        $exfil = "exfil" ascii nocase
        $implant = "implant" ascii nocase
        $payload = "payload" ascii nocase
    condition:
        any of them
}

rule Linux_Crypto_Keys {
    meta:
        description = "Detects potential cryptographic keys in memory"
        severity = "info"
    strings:
        $rsa_key = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $ssh_key = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
        $aws_key = "AKIAIOSFODNN7EXAMPLE" ascii
        $api_key = "api_key" ascii nocase
        $password = "password" ascii nocase
        $secret = "secret" ascii nocase
    condition:
        any of them
}

rule Linux_ELF_Executable {
    meta:
        description = "Detects ELF executable in memory (potential code injection)"
        severity = "medium"
    strings:
        $elf_magic = "\x7fELF" 
    condition:
        $elf_magic
}

rule Linux_Shellcode_Patterns {
    meta:
        description = "Detects common shellcode patterns"
        severity = "high"
    strings:
        $execve = "\xcd\x80" // int 0x80 (Linux syscall)
        $syscall = "\x0f\x05" // syscall instruction
        $nop_sled = "\x90\x90\x90\x90" // NOP sled
    condition:
        any of them
}
'''
        try:
            return yara.compile(source=rules_source)
        except yara.Error as e:
            print(f"⚠️  Warning: Failed to compile default rules: {e}")
            return None
    
    def _load_rules(self, rules_path: str):
        """Load YARA rules from file"""
        if not os.path.exists(rules_path):
            print(f"⚠️  Warning: Rules file not found: {rules_path}")
            self.rules = self._compile_default_rules()
            return
        
        try:
            self.rules = yara.compile(filepath=rules_path)
            print(f"✓ Loaded YARA rules from: {rules_path}")
        except yara.Error as e:
            print(f"✗ Error loading YARA rules: {e}")
            self.rules = self._compile_default_rules()
    
    def scan_memory_dump(self, dump_path: str) -> List[Dict[str, Any]]:
        """Scan memory dump file with YARA rules"""
        if not self.rules:
            print("✗ No YARA rules loaded")
            return []
        
        if not os.path.exists(dump_path):
            print(f"✗ Dump file not found: {dump_path}")
            return []
        
        try:
            print(f"\n[*] Scanning memory dump with YARA...")
            matches = self.rules.match(dump_path)
            
            for match in matches:
                result = {
                    'rule': match.rule,
                    'namespace': match.namespace,
                    'tags': match.tags,
                    'meta': match.meta,
                    'strings': []
                }
                
                for string in match.strings:
                    result['strings'].append({
                        'identifier': string.identifier,
                        'offset': string.offset,
                        'data': string.data.decode('utf-8', errors='ignore')[:200]
                    })
                
                self.results.append(result)
                print(f"  ⚠️  Match: {match.rule} at offset {hex(string.offset)}")
            
            print(f"✓ YARA scan completed: {len(self.results)} matches found")
            return self.results
            
        except Exception as e:
            print(f"✗ Error during YARA scan: {e}")
            return []
    
    def scan_process_memory(self, process_data: bytes, pid: int = None) -> List[Dict[str, Any]]:
        """Scan process memory data"""
        if not self.rules:
            return []
        
        try:
            matches = self.rules.match(data=process_data)
            results = []
            
            for match in matches:
                results.append({
                    'pid': pid,
                    'rule': match.rule,
                    'strings': [
                        {
                            'identifier': s.identifier,
                            'data': s.data.decode('utf-8', errors='ignore')[:100]
                        }
                        for s in match.strings
                    ]
                })
            
            return results
        except Exception as e:
            print(f"✗ Error scanning process memory: {e}")
            return []
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics"""
        severity_counts = {'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        for result in self.results:
            severity = result.get('meta', {}).get('severity', 'info')
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        return {
            'total_matches': len(self.results),
            'by_severity': severity_counts,
            'rules_triggered': list(set(r['rule'] for r in self.results))
        }