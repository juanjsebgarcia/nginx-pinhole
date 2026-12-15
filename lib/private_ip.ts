import net from 'node:net';
import { parseRange } from './cidr.ts';

// Only ranges that can never be a visitor from the public internet belong here:
// anything listed skips the country check. Transition ranges that carry public
// traffic (IPv4-mapped, NAT64, Teredo, 6to4) are deliberately left out.
const PRIVATE_RANGES_IPV6 = [
    '::/128',
    '::1/128',
    '64:ff9b:1::/48',
    '100::/64',
    '2001:20::/28',
    '2001:db8::/32',
    '3fff::/20',
    '5f00::/16',
    'fc00::/7',
    'fe80::/10',
    'ff00::/8',
];

const PRIVATE_RANGES_IPV4 = [
    '0.0.0.0/8',
    '10.0.0.0/8',
    '100.64.0.0/10',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '172.16.0.0/12',
    '192.0.0.0/24',
    '192.0.2.0/24',
    '192.88.99.0/24',
    '192.168.0.0/16',
    '198.18.0.0/15',
    '198.51.100.0/24',
    '203.0.113.0/24',
    '224.0.0.0/4',
    '233.252.0.0/24',
    '240.0.0.0/4',
    '255.255.255.255/32',
];

const RANGES_IPV4 = PRIVATE_RANGES_IPV4.map((range) => parseRange(range));
const RANGES_IPV6 = PRIVATE_RANGES_IPV6.map((range) => parseRange(range));

export const isPrivateIP = (ip: string): boolean => {
    const ranges = net.isIPv4(ip) ? RANGES_IPV4 : RANGES_IPV6;
    return ranges.some((range) => range.contains(ip));
};

const LAN_RANGES_IPV4 = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].map((range) => parseRange(range));
const isLanIPv4 = (ip: string): boolean => net.isIPv4(ip) && LAN_RANGES_IPV4.some((range) => range.contains(ip));

// Whether `visitor` looks like the gateway of the private network that the
// proxy (`peer`, the address /verify is asked from) is on: an x.y.z.1 or
// x.y.0.1 address of the proxy's own x.y range. That is the address every
// visitor arrives with when something in front of the proxy rewrites them,
// such as Docker's userland proxy, which takes the IPv6 connections of a
// dual-stack host and passes them on from the bridge's gateway (on Docker's
// default networks, 172.17.0.1 to 172.31.0.1). docs/proxy-setup.md, "Docker
// and IPv6".
export const isNetworkGateway = (visitor: string, peer: string | null | undefined): boolean => {
    if (!peer || visitor === peer || !isLanIPv4(visitor) || !isLanIPv4(peer)) return false;
    const [a, b, c, d] = visitor.split('.');
    const [pa, pb, pc] = peer.split('.');
    return d === '1' && a === pa && b === pb && (c === pc || c === '0');
};
