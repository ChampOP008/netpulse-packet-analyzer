// 1. Password Strength, Entropy & Breach Dictionary Engine
const COMMON_BREACHED = new Set([
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111',
  '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890',
  'admin', 'admin123', 'password123', 'welcome', 'iloveyou', 'pass@123', 'root123',
]);

function formatCrackTime(seconds) {
  if (seconds < 1) return 'Instant (< 1 sec)';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)}k years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
  return 'Centuries (1B+ years)';
}

export function analyzePassword(pw) {
  const lower = pw.toLowerCase();
  const hasLower = /[a-z]/.test(pw);
  const hasUpper = /[A-Z]/.test(pw);
  const hasDigit = /\d/.test(pw);
  const hasSymbol = /[^A-Za-z0-9]/.test(pw);
  const hasMinLen = pw.length >= 12;
  const noRepeatSeq = !/(.)\1{2,}/.test(pw) && !/(012|123|234|345|456|567|678|789|qwe|asd|zxc)/i.test(pw);
  const inBreachList = COMMON_BREACHED.has(lower);

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 32;

  const entropyBits = pw.length && pool ? Math.round(pw.length * Math.log2(pool)) : 0;
  const effectiveEntropy = inBreachList ? Math.min(12, entropyBits) : entropyBits;
  const guessesPerSec = 1e10; // 10 billion GPU guesses/sec
  const crackSeconds = effectiveEntropy > 0 ? Math.pow(2, effectiveEntropy - 1) / guessesPerSec : 0;

  let score = 0;
  if (pw.length >= 8) score += 15;
  if (hasMinLen) score += 20;
  if (hasLower && hasUpper) score += 20;
  if (hasDigit) score += 15;
  if (hasSymbol) score += 20;
  if (noRepeatSeq && pw.length > 0) score += 10;
  if (inBreachList) score = Math.min(score, 10);

  const verdict =
    pw.length === 0
      ? 'Empty'
      : inBreachList
        ? 'Compromised (Breached)'
        : score >= 85
          ? 'Enterprise Strong'
          : score >= 60
            ? 'Moderate'
            : 'Weak';

  return {
    score,
    entropyBits: effectiveEntropy,
    crackTime: pw.length ? formatCrackTime(crackSeconds) : '—',
    verdict,
    inBreachList,
    rules: [
      { label: 'At least 12 characters', pass: hasMinLen },
      { label: 'Uppercase & lowercase letters', pass: hasLower && hasUpper },
      { label: 'Numeric digits (0–9)', pass: hasDigit },
      { label: 'Special symbols (!@#$...)', pass: hasSymbol },
      { label: 'No keyboard/repeating patterns', pass: pw.length > 0 && noRepeatSeq },
      { label: 'Not in known breach dictionary', pass: pw.length > 0 && !inBreachList },
    ],
  };
}

export function generateStrongPassword(length = 16) {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+';
  const arr = new Uint32Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => charset[n % charset.length]).join('');
}

// 2. Network Packet Capture & Traffic Analyzer
export const SAMPLE_PACKETS = [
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

// 3. Phishing URL Detector (ML Feature Weight Model)
const RISKY_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.zip', '.click', '.work'];
const IMPERSONATED_BRANDS = ['paypal', 'microsoft', 'amazon', 'google', 'apple', 'hdfc', 'sbi', 'icici', 'netflix'];

export function analyzePhishingUrl(rawUrl) {
  let normalized = rawUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `http://${normalized}`;
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return { valid: false, error: 'Enter a valid URL (e.g. https://example.com)' };
  }

  const host = parsed.hostname.toLowerCase();
  const full = parsed.href.toLowerCase();
  const features = [];

  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  features.push({
    name: 'IP Address Host',
    triggered: isIp,
    weight: 28,
    detail: isIp ? 'Host uses raw IPv4 instead of domain name' : 'Uses standard domain hostname',
  });

  const noHttps = parsed.protocol !== 'https:';
  features.push({
    name: 'Unencrypted HTTP',
    triggered: noHttps,
    weight: 16,
    detail: noHttps ? 'Missing TLS/HTTPS transport' : 'HTTPS protocol verified',
  });

  const hasAtSymbol = full.includes('@');
  features.push({
    name: '@ Credential Trick',
    triggered: hasAtSymbol,
    weight: 22,
    detail: hasAtSymbol ? 'Contains "@" URL authority obfuscation' : 'No "@" redirect trick',
  });

  const subCount = Math.max(0, host.split('.').length - 2);
  features.push({
    name: 'Excessive Subdomains',
    triggered: subCount >= 3,
    weight: 14,
    detail: `${subCount} subdomain level(s) detected`,
  });

  const riskyTld = RISKY_TLDS.some((tld) => host.endsWith(tld));
  features.push({
    name: 'High-Risk TLD',
    triggered: riskyTld,
    weight: 18,
    detail: riskyTld ? 'Abused free/low-reputation TLD suffix' : 'Standard TLD reputation',
  });

  const hasPunycode = host.includes('xn--');
  features.push({
    name: 'Punycode / Homoglyph',
    triggered: hasPunycode,
    weight: 22,
    detail: hasPunycode ? 'IDN punycode prefix "xn--" detected' : 'Pure ASCII domain',
  });

  const longUrl = full.length > 75;
  features.push({
    name: 'Abnormal URL Length',
    triggered: longUrl,
    weight: 10,
    detail: `${full.length} characters (threshold > 75)`,
  });

  const brandSpoof =
    /paypa1|micros0ft|amaz0n|g00gle|app1e|verify-kyc|login-secure|update-account/i.test(full) ||
    (IMPERSONATED_BRANDS.some((b) => full.includes(b)) && !IMPERSONATED_BRANDS.some((b) => host === `${b}.com` || host.endsWith(`.${b}.com`)));
  features.push({
    name: 'Brand Spoof / Lookalike Pattern',
    triggered: brandSpoof,
    weight: 26,
    detail: brandSpoof
      ? 'Suspicious brand/verification keyword outside official domain'
      : 'No brand impersonation pattern flagged',
  });

  const rawScore = features.reduce((sum, f) => sum + (f.triggered ? f.weight : 0), 0);
  const probability = Math.min(99, Math.max(2, Math.round(rawScore)));
  const verdict =
    probability >= 55 ? 'High-Risk Phishing' : probability >= 25 ? 'Suspicious' : 'Legitimate';

  return {
    valid: true,
    url: parsed.href,
    host,
    probability,
    verdict,
    features,
  };
}

// 4. Web App Security Scanner (OWASP Top 10 Lab Auditor)
export const SAMPLE_LAB_HEADERS = `HTTP/1.1 200 OK
Server: Apache/2.4.49 (Ubuntu)
X-Powered-By: Express
Access-Control-Allow-Origin: *
Set-Cookie: session_id=abc123; Path=/
Content-Type: text/html; charset=UTF-8`;

export const SAMPLE_LAB_HTML = `<script src="http://cdn.legacy-lab.local/app.js"></script>
<a href="https://external.example.com" target="_blank">Partner Link</a>
<script>
  const userInput = location.hash.slice(1);
  document.getElementById('out').innerHTML = userInput;
</script>`;

export function scanLabApp(headersText, htmlText) {
  const lowerHeaders = headersText.toLowerCase();
  const findings = [];

  if (!lowerHeaders.includes('content-security-policy')) {
    findings.push({
      severity: 'high',
      owasp: 'A05: Security Misconfiguration',
      title: 'Missing Content-Security-Policy (CSP)',
      remediation: "Add: Content-Security-Policy: default-src 'self'; object-src 'none';",
    });
  }
  if (!lowerHeaders.includes('strict-transport-security')) {
    findings.push({
      severity: 'medium',
      owasp: 'A02: Cryptographic Failures',
      title: 'Missing Strict-Transport-Security (HSTS)',
      remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains',
    });
  }
  if (!lowerHeaders.includes('x-frame-options')) {
    findings.push({
      severity: 'medium',
      owasp: 'A05: Clickjacking Risk',
      title: 'Missing X-Frame-Options Header',
      remediation: 'Add: X-Frame-Options: DENY (or CSP frame-ancestors)',
    });
  }
  if (lowerHeaders.includes('access-control-allow-origin: *')) {
    findings.push({
      severity: 'medium',
      owasp: 'A01: Broken Access Control',
      title: 'Wildcard CORS Policy (Access-Control-Allow-Origin: *)',
      remediation: 'Restrict CORS origin to explicit trusted frontend domains.',
    });
  }
  if (/x-powered-by:|server:/i.test(headersText)) {
    findings.push({
      severity: 'low',
      owasp: 'A05: Fingerprinting',
      title: 'Server / Framework Version Disclosed',
      remediation: 'Disable X-Powered-By and minimize Server banner headers.',
    });
  }
  if (/set-cookie:/i.test(headersText) && !(/httponly/i.test(headersText) && /secure/i.test(headersText))) {
    findings.push({
      severity: 'high',
      owasp: 'A07: Auth Failures',
      title: 'Cookie Missing HttpOnly or Secure Flag',
      remediation: 'Set HttpOnly; Secure; SameSite=Lax on all session cookies.',
    });
  }
  if (/src=["']http:\/\//i.test(htmlText)) {
    findings.push({
      severity: 'high',
      owasp: 'A02: Mixed Content',
      title: 'Insecure http:// Script Included in HTML',
      remediation: 'Upgrade all external script references to HTTPS with SRI hashes.',
    });
  }
  if (/\.innerHTML\s*=|eval\(/i.test(htmlText)) {
    findings.push({
      severity: 'critical',
      owasp: 'A03: Injection / DOM XSS',
      title: 'Potential DOM XSS Sink (.innerHTML / eval)',
      remediation: 'Use textContent or sanitize untrusted DOM input with DOMPurify.',
    });
  }

  return findings;
}

// 5. Log-Based Intrusion Detection (SIEM Auth Log Analyzer)
export const SAMPLE_AUTH_LOGS = `Dec 02 02:11:04 prod-bastion sshd[4102]: Failed password for invalid user admin from 185.220.101.4 port 44120 ssh2
Dec 02 02:11:07 prod-bastion sshd[4105]: Failed password for invalid user ubuntu from 185.220.101.4 port 44122 ssh2
Dec 02 02:11:11 prod-bastion sshd[4109]: Failed password for root from 185.220.101.4 port 44128 ssh2
Dec 02 02:11:14 prod-bastion sshd[4114]: Failed password for root from 185.220.101.4 port 44131 ssh2
Dec 02 02:11:18 prod-bastion sshd[4118]: Failed password for postgres from 185.220.101.4 port 44135 ssh2
Dec 02 02:12:02 prod-web nginx: 45.142.120.9 "GET /../../etc/passwd HTTP/1.1" 404
Dec 02 02:12:09 prod-web nginx: 45.142.120.9 "GET /products?id=1%20UNION%20SELECT%20null,password HTTP/1.1" 403
Dec 02 02:12:15 prod-web nginx: 45.142.120.9 "POST /wp-login.php HTTP/1.1" 404
Dec 02 02:14:40 prod-bastion sshd[4201]: Failed password for root from 91.240.118.172 port 51002 ssh2
Dec 02 02:14:45 prod-bastion sshd[4204]: Accepted password for root from 91.240.118.172 port 51009 ssh2
Dec 02 02:15:10 prod-bastion sshd[4210]: Accepted publickey for abhay from 103.21.54.12 port 58210 ssh2`;

export function analyzeAuthLogs(rawLogs) {
  const lines = rawLogs.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const ipStats = new Map();
  const alerts = [];

  for (const line of lines) {
    const ipMatch = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    const ip = ipMatch ? ipMatch[1] : null;
    if (!ip) continue;

    if (!ipStats.has(ip)) {
      ipStats.set(ip, { ip, failedLogins: 0, webProbes: 0, acceptedRoot: false, users: new Set() });
    }
    const stat = ipStats.get(ip);

    const userMatch = line.match(/for (?:invalid user )?([a-zA-Z0-9_-]+) from/);
    if (userMatch) stat.users.add(userMatch[1]);

    if (/failed password/i.test(line)) {
      stat.failedLogins += 1;
    }
    if (/accepted password for root/i.test(line)) {
      stat.acceptedRoot = true;
    }
    if (/(\.\.\/|union\s+select|wp-login\.php|etc\/passwd)/i.test(line)) {
      stat.webProbes += 1;
    }
  }

  for (const stat of ipStats.values()) {
    if (stat.failedLogins >= 4) {
      alerts.push({
        severity: 'high',
        ip: stat.ip,
        type: stat.users.size >= 3 ? 'Password Spraying / Credential Stuffing' : 'SSH Brute-Force Burst',
        detail: `${stat.failedLogins} failed login attempts targeting ${stat.users.size} account(s): ${Array.from(stat.users).join(', ')}`,
      });
    }
    if (stat.acceptedRoot && stat.failedLogins > 0) {
      alerts.push({
        severity: 'critical',
        ip: stat.ip,
        type: 'Root Login After Prior Failure',
        detail: `Root SSH session accepted immediately after ${stat.failedLogins} failed attempt(s).`,
      });
    }
    if (stat.webProbes > 0) {
      alerts.push({
        severity: 'high',
        ip: stat.ip,
        type: 'Web Path Traversal / SQLi Probe',
        detail: `${stat.webProbes} suspicious web probe(s) (etc/passwd, UNION SELECT, wp-login).`,
      });
    }
  }

  const flaggedIps = Array.from(new Set(alerts.map((a) => a.ip)));
  return {
    totalLines: lines.length,
    uniqueIps: ipStats.size,
    alerts,
    flaggedIps,
    blockCommands: flaggedIps.map((ip) => `sudo ufw deny from ${ip} to any`),
  };
}
