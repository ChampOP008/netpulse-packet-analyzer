export type PacketProtocol = 'TLSv1.3' | 'DNS' | 'SSH' | 'HTTP' | 'TCP' | string;

export interface PacketRecord {
  id: number;
  time: string;
  src: string;
  dst: string;
  protocol: PacketProtocol;
  length: number;
  flags: string;
  info: string;
  hex: string;
  anomaly: string | null;
}

export const SAMPLE_PACKETS: PacketRecord[] = [
  {
    id: 1,
    time: '00:00.012',
    src: '192.168.1.24:51422',
    dst: '10.0.4.18:443',
    protocol: 'TLSv1.3',
    length: 1420,
    flags: 'PSH, ACK',
    info: 'Application Data · Encrypted API Payload',
    hex: '17 03 03 05 87 a9 4f 2c 91 d8 33 e1 8b 04 7a c2',
    anomaly: null,
  },
  {
    id: 2,
    time: '00:00.104',
    src: '192.168.1.24:59102',
    dst: '8.8.8.8:53',
    protocol: 'DNS',
    length: 94,
    flags: 'QUERY',
    info: 'Standard query A api.github.com',
    hex: 'd2 19 01 00 00 01 00 00 00 00 00 00 03 61 70 69',
    anomaly: null,
  },
  {
    id: 3,
    time: '00:00.289',
    src: '45.142.120.9:44102',
    dst: '10.0.4.18:22',
    protocol: 'SSH',
    length: 186,
    flags: 'SYN, PSH',
    info: 'Repeated SSH authentication probe (root)',
    hex: '53 53 48 2d 32 2e 30 2d 4f 70 65 6e 53 53 48 5f',
    anomaly: 'Suspicious SSH Brute-Force Probe',
  },
  {
    id: 4,
    time: '00:00.415',
    src: '192.168.1.55:53210',
    dst: '172.16.0.12:80',
    protocol: 'HTTP',
    length: 412,
    flags: 'PSH, ACK',
    info: 'POST /legacy/login HTTP/1.1 (cleartext form body)',
    hex: '50 4f 53 54 20 2f 6c 65 67 61 63 79 2f 6c 6f 67',
    anomaly: 'Unencrypted HTTP Credential Transport',
  },
  {
    id: 5,
    time: '00:00.510',
    src: '185.220.101.4:60211',
    dst: '10.0.4.18:3306',
    protocol: 'TCP',
    length: 60,
    flags: 'SYN',
    info: 'Port scan probe targeting MySQL 3306',
    hex: '45 00 00 3c 1c 46 40 00 40 06 b1 e6 ac 10 0a 63',
    anomaly: 'External DB Port Scan (SYN)',
  },
  {
    id: 6,
    time: '00:00.642',
    src: '10.0.4.18:53',
    dst: '192.168.1.88:55110',
    protocol: 'DNS',
    length: 238,
    flags: 'QUERY',
    info: 'Query TXT a9f8e1c4b72201d9e.exfil-check.xyz',
    hex: '8a 31 01 00 00 01 00 00 00 00 00 00 11 61 39 66',
    anomaly: 'High-Entropy Subdomain (Possible DNS Tunnel)',
  },
  {
    id: 7,
    time: '00:00.890',
    src: '192.168.1.24:51423',
    dst: '10.0.4.18:443',
    protocol: 'TLSv1.3',
    length: 892,
    flags: 'ACK',
    info: 'Server Hello · X25519 Key Share',
    hex: '16 03 03 03 77 02 00 00 73 03 03 4a 8c e2 11 55',
    anomaly: null,
  },
];
