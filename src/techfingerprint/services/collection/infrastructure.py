"""Manual IP port discovery and imported network observations."""
import ipaddress, shutil, xml.etree.ElementTree as ET
from techfingerprint.shared.models import PortRecord
from techfingerprint.shared.models import ServiceEndpoint
from techfingerprint.shared.urls import normalize_url
from techfingerprint.infrastructure.filesystem.jsonl import append_jsonl

class InfrastructureCollector:

    def __init__(self, policy, runner, logs, tool_path=None):
        self.policy = policy
        self.runner = runner
        self.logs = logs
        self.tool_path = tool_path or shutil.which('nmap')

    def ports(self, asset, manual):
        known = [p for p in asset.ports if p.state.lower() == 'open']
        if not manual:
            return (known, None)
        if not self.tool_path:
            return (known, 'Nmap missing: manual IP port discovery unavailable; explicit ports only if supplied')
        ip = ipaddress.ip_address(asset.value)
        self.logs.mkdir(parents=True, exist_ok=True)
        xml = self.logs / f'ip-{asset.id}.xml'
        args = [self.tool_path, '-n', '-Pn', '-sT', '-sV', '--version-light']
        if ip.version == 6:
            args.append('-6')
        explicit = ','.join((str(p.port) for p in known if p.protocol == 'tcp')) or self.policy.port_scan_ports
        args += ['-p', explicit] if explicit else ['--top-ports', str(self.policy.port_scan_top_ports)]
        args += ['-oX', str(xml), str(ip)]
        r = self.runner.run(args, stdout_path=xml.with_suffix('.stdout.log'), stderr_path=xml.with_suffix('.stderr.log'), timeout=self.policy.command_timeout)
        try:
            ports = []
            for node in ET.parse(xml).getroot().findall('.//port'):
                s = node.find('state')
                svc = node.find('service')
                if s is None or s.get('state') != 'open':
                    continue
                attrs = svc.attrib if svc is not None else {}
                name = attrs.get('product') or attrs.get('name')
                if attrs.get('tunnel') == 'ssl' and 'http' in (attrs.get('name') or ''):
                    name = 'HTTPS ' + (name or '')
                ports.append(PortRecord(int(node.get('portid')), node.get('protocol', 'tcp'), 'open', name, attrs.get('version'), application_protocol='https' if attrs.get('tunnel') == 'ssl' and 'http' in attrs.get('name', '') else attrs.get('name')))
            return (ports, None if r.returncode == 0 else 'Nmap exited nonzero')
        except (OSError, ET.ParseError, ValueError):
            return ([], 'Nmap output unavailable or invalid')
