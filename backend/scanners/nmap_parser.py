import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    hosts = []

    for host_element in root.findall('host'):
        address = ''
        address_element = host_element.find("address[@addrtype='ipv4']")
        if address_element is not None:
            address = address_element.get('addr', '')

        hostname = ''
        hostname_element = host_element.find("hostnames/hostname")
        if hostname_element is not None:
            hostname = hostname_element.get('name', '')

        ports = []
        for port_element in host_element.findall('ports/port'):
            protocol = port_element.get('protocol', 'tcp')
            port_number = port_element.get('portid')
            state_element = port_element.find('state')
            service_element = port_element.find('service')
            ports.append({
                'port': int(port_number) if port_number and port_number.isdigit() else port_number,
                'protocol': protocol,
                'state': state_element.get('state') if state_element is not None else 'unknown',
                'service': service_element.get('name') if service_element is not None else 'unknown',
            })

        hosts.append({'address': address, 'hostname': hostname, 'ports': ports})

    return hosts
