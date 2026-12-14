'use strict';

const net = require('net');
const dns = require('dns');
const { promisify } = require('util');

const dnsLookup = promisify(dns.lookup);

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => ((acc << 8) + Number(part)) >>> 0, 0);
}

function isPrivateOrReservedIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const value = ip.trim().toLowerCase();

  if (value === '::' || value === '::1' || value === '0.0.0.0') return true;
  if (value.startsWith('fe80:') || value.startsWith('fc') || value.startsWith('fd')) return true;

  if (net.isIPv4(value)) {
    const n = ipv4ToInt(value);
    const ranges = [
      [ipv4ToInt('0.0.0.0'), ipv4ToInt('0.255.255.255')],
      [ipv4ToInt('10.0.0.0'), ipv4ToInt('10.255.255.255')],
      [ipv4ToInt('100.64.0.0'), ipv4ToInt('100.127.255.255')],
      [ipv4ToInt('127.0.0.0'), ipv4ToInt('127.255.255.255')],
      [ipv4ToInt('169.254.0.0'), ipv4ToInt('169.254.255.255')],
      [ipv4ToInt('172.16.0.0'), ipv4ToInt('172.31.255.255')],
      [ipv4ToInt('192.0.0.0'), ipv4ToInt('192.0.0.255')],
      [ipv4ToInt('192.0.2.0'), ipv4ToInt('192.0.2.255')],
      [ipv4ToInt('192.168.0.0'), ipv4ToInt('192.168.255.255')],
      [ipv4ToInt('198.18.0.0'), ipv4ToInt('198.19.255.255')],
      [ipv4ToInt('198.51.100.0'), ipv4ToInt('198.51.100.255')],
      [ipv4ToInt('203.0.113.0'), ipv4ToInt('203.0.113.255')],
      [ipv4ToInt('224.0.0.0'), ipv4ToInt('255.255.255.255')]
    ];
    return ranges.some(([start, end]) => n >= start && n <= end);
  }

  if (net.isIPv6(value)) {
    if (value === '::1') return true;
    if (value.startsWith('::ffff:')) {
      const mapped = value.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
    }
    return true;
  }

  return true;
}

function isBlockedHostnameLiteral(host) {
  const hostname = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  if (!hostname) return true;
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) return true;
  if (hostname === 'metadata.google.internal') return true;
  if (net.isIP(hostname)) return isPrivateOrReservedIp(hostname);
  return false;
}

async function assertPublicOutboundHost(host) {
  const hostname = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    const err = new Error('Host fehlt.');
    err.code = 'HOST_BLOCKED';
    throw err;
  }
  if (isBlockedHostnameLiteral(hostname)) {
    const err = new Error('Private oder lokale Hosts sind nicht erlaubt.');
    err.code = 'HOST_BLOCKED';
    throw err;
  }

  let lookup;
  try {
    lookup = await dnsLookup(hostname, { all: true, verbatim: true });
  } catch (dnsErr) {
    const err = new Error('Host konnte nicht aufgelöst werden.');
    err.code = 'HOST_DNS';
    err.cause = dnsErr;
    throw err;
  }

  const addresses = Array.isArray(lookup) ? lookup : [lookup];
  if (!addresses.length) {
    const err = new Error('Host konnte nicht aufgelöst werden.');
    err.code = 'HOST_DNS';
    throw err;
  }

  for (const entry of addresses) {
    const address = entry && entry.address ? entry.address : entry;
    if (isPrivateOrReservedIp(String(address))) {
      const err = new Error('Host zeigt auf eine private oder reservierte Adresse.');
      err.code = 'HOST_BLOCKED';
      throw err;
    }
  }

  return hostname;
}

function validatePublicOutboundHostSync(host) {
  const hostname = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  if (!hostname) return { ok: false, error: 'Host fehlt.' };
  if (isBlockedHostnameLiteral(hostname)) {
    return { ok: false, error: 'Private oder lokale Hosts sind nicht erlaubt.' };
  }
  return { ok: true, hostname };
}

module.exports = {
  isPrivateOrReservedIp,
  isBlockedHostnameLiteral,
  assertPublicOutboundHost,
  validatePublicOutboundHostSync
};
