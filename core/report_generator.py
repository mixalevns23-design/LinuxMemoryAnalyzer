"""
Enhanced Report Generator Module
Generates comprehensive forensic reports in multiple formats
"""

import json
from datetime import datetime
from typing import Dict, List, Any


class ReportGenerator:
    """Generate forensic analysis reports in various formats"""
    
    def __init__(self):
        self.sections = {}
        self.metadata = {}
        self.start_time = datetime.now()
    
    def set_metadata(self, dump_file: str, kernel_version: str, tool_version: str = "1.0.0"):
        """Set report metadata"""
        self.metadata = {
            'tool': 'LinuxMemoryAnalyzer',
            'version': tool_version,
            'dump_file': dump_file,
            'kernel_version': kernel_version,
            'analysis_start': self.start_time.strftime('%Y-%m-%d %H:%M:%S'),
            'analysis_end': None,
            'duration': None
        }
    
    def add_section(self, name: str, data: Any, statistics: Dict = None):
        """Add section to report"""
        self.sections[name] = {
            'data': data,
            'statistics': statistics,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def _calculate_risk_score(self) -> Dict[str, Any]:
        """Calculate overall risk score based on findings"""
        score = 0
        max_score = 100
        findings = []
        
        # Check YARA results
        if 'YARA' in self.sections:
            yara_stats = self.sections['YARA'].get('statistics', {})
            severity_counts = yara_stats.get('by_severity', {})
            score += severity_counts.get('high', 0) * 15
            score += severity_counts.get('medium', 0) * 5
            findings.append(f"YARA matches: {yara_stats.get('total_matches', 0)}")
        
        # Check MalwareBazaar results
        if 'MALWAREBAZAAR' in self.sections:
            mb_stats = self.sections['MALWAREBAZAAR'].get('statistics', {})
            malware_found = mb_stats.get('malware_found', 0)
            score += malware_found * 25
            if malware_found > 0:
                findings.append(f"Known malware: {malware_found} files")
        
        # Check confidential data
        if 'CONFIDENTIAL_DATA' in self.sections:
            cd_stats = self.sections['CONFIDENTIAL_DATA'].get('statistics', {})
            severity_counts = cd_stats.get('by_severity', {})
            score += severity_counts.get('critical', 0) * 20
            score += severity_counts.get('high', 0) * 10
            findings.append(f"Sensitive data: {cd_stats.get('total_findings', 0)} items")
        
        # Check suspicious commands
        if 'BASH_HISTORY' in self.sections:
            bash_data = self.sections['BASH_HISTORY'].get('data', {})
            suspicious = bash_data.get('suspicious', [])
            score += len(suspicious) * 5
            if suspicious:
                findings.append(f"Suspicious commands: {len(suspicious)}")
        
        # Normalize score
        score = min(score, max_score)
        
        # Determine risk level
        if score >= 75:
            risk_level = "CRITICAL"
            color = "🔴"
        elif score >= 50:
            risk_level = "HIGH"
            color = "🟠"
        elif score >= 25:
            risk_level = "MEDIUM"
            color = "🟡"
        elif score > 0:
            risk_level = "LOW"
            color = "🟢"
        else:
            risk_level = "SAFE"
            color = "✅"
        
        return {
            'score': score,
            'max_score': max_score,
            'level': risk_level,
            'icon': color,
            'findings': findings
        }
    
    def generate_text(self) -> str:
        """Generate text format report"""
        report = []
        
        # Header
        report.append("=" * 90)
        report.append(" " * 25 + "LINUX MEMORY ANALYZER")
        report.append(" " * 28 + "Forensic Report")
        report.append("=" * 90)
        report.append("")
        
        # Metadata
        report.append("GENERAL INFORMATION")
        report.append("-" * 90)
        report.append(f"Tool:              {self.metadata.get('tool')} v{self.metadata.get('version')}")
        report.append(f"Dump File:         {self.metadata.get('dump_file')}")
        report.append(f"Kernel Version:    {self.metadata.get('kernel_version')}")
        report.append(f"Analysis Started:  {self.metadata.get('analysis_start')}")
        report.append(f"Analysis Ended:    {self.metadata.get('analysis_end', 'In Progress')}")
        report.append("")
        
        # Risk Assessment
        risk = self._calculate_risk_score()
        report.append("RISK ASSESSMENT")
        report.append("-" * 90)
        report.append(f"Risk Level: {risk['icon']} {risk['level']} ({risk['score']}/{risk['max_score']})")
        if risk['findings']:
            report.append("")
            report.append("Key Findings:")
            for finding in risk['findings']:
                report.append(f"  • {finding}")
        report.append("")
        
        # Processes
        if 'PROCESSES' in self.sections:
            report.append("-" * 90)
            report.append("PROCESSES")
            report.append("-" * 90)
            processes = self.sections['PROCESSES']['data']
            if isinstance(processes, list):
                report.append(f"{'PID':<10} {'PPID':<10} {'NAME':<30} {'OFFSET':<20}")
                report.append("-" * 90)
                for proc in processes[:20]:
                    report.append(f"{proc.get('pid', 'N/A'):<10} {proc.get('ppid', 'N/A'):<10} {proc.get('name', 'N/A'):<30} {proc.get('offset', 'N/A'):<20}")
                if len(processes) > 20:
                    report.append(f"... and {len(processes) - 20} more processes")
            report.append("")
        
        # Bash History
        if 'BASH_HISTORY' in self.sections:
            report.append("-" * 90)
            report.append("BASH HISTORY")
            report.append("-" * 90)
            bash_data = self.sections['BASH_HISTORY']['data']
            if isinstance(bash_data, dict) and 'all' in bash_data:
                commands = bash_data['all']
                for cmd in commands[:15]:
                    if isinstance(cmd, str):
                        report.append(f"  {cmd[:100]}")
                    else:
                        report.append(f"  [{cmd.get('timestamp', '')}] {cmd.get('command', '')[:100]}")
                
                if bash_data.get('suspicious'):
                    report.append("")
                    report.append("⚠️  SUSPICIOUS COMMANDS:")
                    for cmd in bash_data['suspicious'][:10]:
                        report.append(f"    {cmd[:120]}")
            report.append("")
        
        # YARA Results
        if 'YARA' in self.sections:
            report.append("-" * 90)
            report.append("YARA SCAN RESULTS")
            report.append("-" * 90)
            yara_results = self.sections['YARA']['data']
            if yara_results:
                for match in yara_results:
                    report.append(f"\n🚨 Rule: {match['rule']}")
                    report.append(f"   Severity: {match.get('meta', {}).get('severity', 'unknown').upper()}")
                    if match.get('tags'):
                        report.append(f"   Tags: {', '.join(match['tags'])}")
                    for s in match.get('strings', []):
                        report.append(f"   - {s['identifier']}: {s['data'][:80]}...")
            else:
                report.append("  ✓ No YARA matches found")
            report.append("")
        
        # MalwareBazaar Results
        if 'MALWAREBAZAAR' in self.sections:
            report.append("-" * 90)
            report.append("MALWAREBAZAAR LOOKUP")
            report.append("-" * 90)
            mb_results = self.sections['MALWAREBAZAAR']['data']
            found = [r for r in mb_results if r.get('found')]
            
            if found:
                report.append(f"\n⚠️  MALWARE DETECTED: {len(found)} file(s)\n")
                for result in found:
                    report.append(f"Hash: {result['hash']}")
                    report.append(f"  Family: {result.get('malware_family', 'Unknown')}")
                    report.append(f"  First Seen: {result.get('first_seen', 'Unknown')}")
            else:
                report.append("  ✓ No known malware found in database")
            report.append("")
        
        # Confidential Data
        if 'CONFIDENTIAL_DATA' in self.sections:
            report.append("-" * 90)
            report.append("CONFIDENTIAL DATA FINDINGS")
            report.append("-" * 90)
            cd_results = self.sections['CONFIDENTIAL_DATA']['data']
            if cd_results:
                critical = [r for r in cd_results if r.get('severity') == 'critical']
                high = [r for r in cd_results if r.get('severity') == 'high']
                
                if critical:
                    report.append(f"\n🔴 CRITICAL ({len(critical)} items):")
                    for item in critical[:10]:
                        report.append(f"  • {item['type']}: {item.get('value', item.get('command', ''))[:80]}")
                
                if high:
                    report.append(f"\n🟠 HIGH SEVERITY ({len(high)} items):")
                    for item in high[:10]:
                        report.append(f"  • {item['type']}: {item.get('value', item.get('command', ''))[:80]}")
            else:
                report.append("  ✓ No sensitive data found")
            report.append("")
        
        # Summary
        report.append("=" * 90)
        report.append("SUMMARY")
        report.append("=" * 90)
        
        stats = []
        for section_name, section_data in self.sections.items():
            if section_data.get('statistics'):
                stats.append(f"{section_name}: {section_data['statistics']}")
        
        report.append(f"Total Sections Analyzed: {len(self.sections)}")
        report.append(f"Risk Score: {risk['score']}/{risk['max_score']} ({risk['level']})")
        report.append("")
        
        # Recommendations
        report.append("RECOMMENDATIONS")
        report.append("-" * 90)
        if risk['score'] >= 75:
            report.append("🔴 CRITICAL: Immediate incident response required!")
            report.append("   1. Isolate affected system from network")
            report.append("   2. Preserve all evidence")
            report.append("   3. Engage incident response team")
            report.append("   4. Begin forensic investigation")
        elif risk['score'] >= 50:
            report.append("🟠 HIGH: Urgent review required")
            report.append("   1. Investigate detected threats")
            report.append("   2. Review suspicious activities")
            report.append("   3. Check for lateral movement")
        elif risk['score'] >= 25:
            report.append("🟡 MEDIUM: Further investigation recommended")
            report.append("   1. Review flagged items")
            report.append("   2. Verify legitimate vs malicious activity")
        else:
            report.append("✅ LOW: No immediate threats detected")
            report.append("   Continue regular monitoring")
        
        report.append("")
        report.append("=" * 90)
        report.append(" " * 30 + "END OF REPORT")
        report.append("=" * 90)
        
        return '\n'.join(report)
    
    def generate_json(self) -> str:
        """Generate JSON format report"""
        report_data = {
            'metadata': self.metadata,
            'risk_assessment': self._calculate_risk_score(),
            'sections': self.sections,
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        
        return json.dumps(report_data, indent=2, default=str, ensure_ascii=False)
    
    def finalize(self):
        """Finalize report metadata"""
        end_time = datetime.now()
        self.metadata['analysis_end'] = end_time.strftime('%Y-%m-%d %H:%M:%S')
        duration = end_time - self.start_time
        self.metadata['duration'] = str(duration)