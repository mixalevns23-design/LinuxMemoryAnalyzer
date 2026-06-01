"""
Confidential Data Scanner Module
Searches for passwords, keys, tokens, and sensitive information in memory
"""

import re
import math
from typing import List, Dict, Any, Tuple


class ConfidentialDataScanner:
    """Scanner for finding confidential data in memory"""
    
    def __init__(self):
        self.results = []
        self.patterns = self._compile_patterns()
    
    def _compile_patterns(self) -> Dict[str, re.Pattern]:
        """Compile regex patterns for sensitive data"""
        patterns = {
            'email': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
            'ipv4': re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
            'ipv6': re.compile(r'\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b'),
            'url': re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+'),
            'jwt_token': re.compile(r'eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*'),
            'aws_access_key': re.compile(r'AKIA[0-9A-Z]{16}'),
            'aws_secret_key': re.compile(r'[A-Za-z0-9/+=]{40}'),
            'private_key': re.compile(r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----'),
            'ssh_key': re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'),
            'password_field': re.compile(r'["\']?password["\']?\s*[:=]\s*["\']?([^\s"\']+)["\']?', re.IGNORECASE),
            'api_key': re.compile(r'["\']?api[_-]?key["\']?\s*[:=]\s*["\']?([^\s"\']+)["\']?', re.IGNORECASE),
            'credit_card': re.compile(r'\b(?:\d{4}[-\s]?){3,4}\d{4}\b'),
            'ssn': re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
            'base64_encoded': re.compile(r'(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'),
        }
        return patterns
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0
        
        entropy = 0.0
        byte_counts = {}
        
        for byte in data:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1
        
        for count in byte_counts.values():
            probability = count / len(data)
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def scan_text(self, text: str, context: str = "memory") -> List[Dict[str, Any]]:
        """Scan text content for confidential data"""
        results = []
        
        for pattern_name, pattern in self.patterns.items():
            matches = pattern.findall(text)
            
            for match in matches:
                # Avoid duplicates and very short matches
                if isinstance(match, tuple):
                    match = match[0] if match[0] else match[1]
                
                if len(match) < 8 and pattern_name not in ['ipv4', 'ipv6']:
                    continue
                
                result = {
                    'type': pattern_name,
                    'value': match[:100],  # Truncate long values
                    'context': context,
                    'severity': self._get_severity(pattern_name)
                }
                results.append(result)
        
        self.results.extend(results)
        return results
    
    def _get_severity(self, pattern_name: str) -> str:
        """Get severity level for data type"""
        severity_map = {
            'private_key': 'critical',
            'ssh_key': 'critical',
            'aws_access_key': 'critical',
            'aws_secret_key': 'critical',
            'password_field': 'high',
            'api_key': 'high',
            'jwt_token': 'high',
            'credit_card': 'high',
            'ssn': 'high',
            'base64_encoded': 'medium',
            'email': 'low',
            'url': 'low',
            'ipv4': 'info',
            'ipv6': 'info'
        }
        return severity_map.get(pattern_name, 'info')
    
    def scan_for_high_entropy(self, data: bytes, block_size: int = 256, threshold: float = 7.5) -> List[Dict[str, Any]]:
        """Scan for high-entropy data (potential keys, encrypted data, packed code)"""
        results = []
        
        for i in range(0, len(data) - block_size, block_size // 2):
            block = data[i:i + block_size]
            entropy = self.calculate_entropy(block)
            
            if entropy >= threshold:
                results.append({
                    'type': 'high_entropy_data',
                    'offset': i,
                    'entropy': round(entropy, 2),
                    'size': block_size,
                    'severity': 'medium',
                    'description': f'High entropy block (entropy: {entropy:.2f}) - possible crypto key or packed code'
                })
        
        self.results.extend(results)
        return results
    
    def scan_bash_history(self, commands: List[Dict]) -> List[Dict[str, Any]]:
        """Scan bash history for sensitive data"""
        results = []
        
        for cmd in commands:
            command_text = cmd.get('command', '')
            
            # Check for passwords in commands
            if any(keyword in command_text.lower() for keyword in ['password', 'passwd', 'pwd']):
                results.append({
                    'type': 'password_in_command',
                    'command': command_text[:200],
                    'timestamp': cmd.get('timestamp', ''),
                    'pid': cmd.get('pid', ''),
                    'severity': 'high'
                })
            
            # Check for API keys
            if any(keyword in command_text.lower() for keyword in ['api_key', 'apikey', 'token']):
                results.append({
                    'type': 'api_key_in_command',
                    'command': command_text[:200],
                    'timestamp': cmd.get('timestamp', ''),
                    'pid': cmd.get('pid', ''),
                    'severity': 'high'
                })
            
            # Check for curl/wget with authentication
            if ('curl' in command_text or 'wget' in command_text) and ('-u' in command_text or '--user' in command_text):
                results.append({
                    'type': 'credentials_in_download',
                    'command': command_text[:200],
                    'timestamp': cmd.get('timestamp', ''),
                    'pid': cmd.get('pid', ''),
                    'severity': 'high'
                })
        
        self.results.extend(results)
        return results
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get scan statistics"""
        type_counts = {}
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        for result in self.results:
            data_type = result.get('type', 'unknown')
            severity = result.get('severity', 'info')
            
            type_counts[data_type] = type_counts.get(data_type, 0) + 1
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        return {
            'total_findings': len(self.results),
            'by_type': type_counts,
            'by_severity': severity_counts
        }