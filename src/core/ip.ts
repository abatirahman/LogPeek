/**
 * Parses an IPv4 string into its four 0-255 octets, or returns null if invalid.
 */
export function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;

  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    octets.push(num);
  }

  return octets as [number, number, number, number];
}

function parseIpv6SegmentGroup(segment: string): number[] | null {
  if (segment === '') return [];
  const parts = segment.split(':');
  const groups: number[] = [];

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] ?? '';
    if (part.includes('.')) {
      // Embedded IPv4 is only valid as the final element
      if (i !== parts.length - 1) return null;
      const ipv4 = parseIpv4Octets(part);
      if (!ipv4) return null;
      groups.push((ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]);
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
      groups.push(parseInt(part, 16));
    }
  }

  return groups;
}

/**
 * Parses an IPv6 string into eight 16-bit integer groups, or returns null if invalid.
 */
export function parseIpv6Groups(ip: string): number[] | null {
  if (!ip.includes(':')) return null;

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  if (doubleColonParts.length === 1) {
    const groups = parseIpv6SegmentGroup(ip);
    return groups && groups.length === 8 ? groups : null;
  }

  const [leftRaw = '', rightRaw = ''] = doubleColonParts;
  // Embedded IPv4 can only appear on the right side when '::' is present
  if (leftRaw.includes('.')) return null;

  const left = parseIpv6SegmentGroup(leftRaw);
  const right = parseIpv6SegmentGroup(rightRaw);
  if (!left || !right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Returns true if the string is a valid IPv4 or IPv6 address.
 */
export function isValidIp(ip: string): boolean {
  return parseIpv4Octets(ip) !== null || parseIpv6Groups(ip) !== null;
}

function isPrivateOrLoopbackIpv4Octets(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  return false;
}

/**
 * Returns true if the IP is private, loopback, link-local, or unspecified.
 * Documentation ranges (203.0.113.0/24, 198.51.100.0/24, 2001:db8::/32) return false.
 */
export function isPrivateOrLoopbackIp(ip: string): boolean {
  const ipv4 = parseIpv4Octets(ip);
  if (ipv4) {
    return isPrivateOrLoopbackIpv4Octets(ipv4);
  }

  const ipv6 = parseIpv6Groups(ip);
  if (!ipv6) return false;

  const isAllZeroPrefix =
    ipv6[0] === 0 &&
    ipv6[1] === 0 &&
    ipv6[2] === 0 &&
    ipv6[3] === 0 &&
    ipv6[4] === 0;

  // :: (unspecified) and ::1 (loopback)
  if (isAllZeroPrefix && ipv6[5] === 0 && ipv6[6] === 0 && (ipv6[7] === 0 || ipv6[7] === 1)) {
    return true;
  }

  // IPv4-mapped IPv6 ::ffff:a.b.c.d
  if (isAllZeroPrefix && ipv6[5] === 0xffff) {
    const g6 = ipv6[6] ?? 0;
    const g7 = ipv6[7] ?? 0;
    return isPrivateOrLoopbackIpv4Octets([
      (g6 >> 8) & 0xff,
      g6 & 0xff,
      (g7 >> 8) & 0xff,
      g7 & 0xff,
    ]);
  }

  const first = ipv6[0] ?? 0;
  // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfe80) return true;
  // fc00::/7 unique local address (fc00::/8 and fd00::/8)
  if ((first & 0xfe00) === 0xfc00) return true;

  return false;
}
