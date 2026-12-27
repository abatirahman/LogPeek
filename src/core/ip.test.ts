import { describe, expect, it } from 'vitest';
import { isValidIp, isPrivateOrLoopbackIp } from './ip';

describe('IP validation and classification', () => {
  it('validates IPv4 addresses', () => {
    expect(isValidIp('203.0.113.10')).toBe(true);
    expect(isValidIp('192.168.1.1')).toBe(true);
    expect(isValidIp('0.0.0.0')).toBe(true);
    expect(isValidIp('255.255.255.255')).toBe(true);
    expect(isValidIp('256.0.0.1')).toBe(false);
    expect(isValidIp('1.2.3')).toBe(false);
    expect(isValidIp('1.2.3.4;')).toBe(false);
    expect(isValidIp('')).toBe(false);
  });

  it('validates IPv6 addresses', () => {
    expect(isValidIp('2001:db8::1')).toBe(true);
    expect(isValidIp('::1')).toBe(true);
    expect(isValidIp('fe80::1ff:fe23:4567:890a')).toBe(true);
    expect(isValidIp('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toBe(true);
    expect(isValidIp('2001:db8:::1')).toBe(false);
    expect(isValidIp('gggg::1')).toBe(false);
  });

  it('identifies private, loopback, link-local, and unspecified IPv4 addresses', () => {
    expect(isPrivateOrLoopbackIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrLoopbackIp('10.0.0.1')).toBe(true);
    expect(isPrivateOrLoopbackIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrLoopbackIp('172.31.255.255')).toBe(true);
    expect(isPrivateOrLoopbackIp('172.15.255.255')).toBe(false);
    expect(isPrivateOrLoopbackIp('172.32.0.1')).toBe(false);
    expect(isPrivateOrLoopbackIp('192.168.1.50')).toBe(true);
    expect(isPrivateOrLoopbackIp('169.254.1.1')).toBe(true);
    expect(isPrivateOrLoopbackIp('0.0.0.0')).toBe(true);
  });

  it('identifies private, loopback, and link-local IPv6 addresses', () => {
    expect(isPrivateOrLoopbackIp('::1')).toBe(true);
    expect(isPrivateOrLoopbackIp('::')).toBe(true);
    expect(isPrivateOrLoopbackIp('fe80::1')).toBe(true);
    expect(isPrivateOrLoopbackIp('fc00::1')).toBe(true);
    expect(isPrivateOrLoopbackIp('fd12:3456:789a::1')).toBe(true);
    expect(isPrivateOrLoopbackIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrLoopbackIp('::ffff:10.0.0.5')).toBe(true);
  });

  it('treats documentation IPs (TEST-NET-2 / TEST-NET-3) and public IPs as non-private', () => {
    expect(isPrivateOrLoopbackIp('203.0.113.42')).toBe(false);
    expect(isPrivateOrLoopbackIp('198.51.100.7')).toBe(false);
    expect(isPrivateOrLoopbackIp('2001:db8::1')).toBe(false);
  });
});
