#!/usr/bin/env python3
"""Bounded, small offline PCAP reader for the book's synthetic examples.
Intentionally supports only little-endian classic PCAP + Ethernet, one optional
802.1Q tag, IPv4, TCP/UDP. Not a production decoder or security engine.
"""
import argparse,hashlib,ipaddress,struct
from pathlib import Path

def read_pcap(path):
    with open(path,'rb') as f:
        head=f.read(24)
        if len(head)!=24: raise ValueError('short PCAP header')
        magic,major,minor,_,_,snap,link=struct.unpack('<IHHIIII',head)
        if (magic,major,minor,link)!=(0xa1b2c3d4,2,4,1):
            raise ValueError('unsupported PCAP format or link type')
        if not 0<snap<=1048576: raise ValueError('unsupported snaplen')
        n=0
        while True:
            h=f.read(16)
            if not h: break
            if len(h)!=16: raise ValueError('short record header')
            sec,us,cap,orig=struct.unpack('<IIII',h)
            if cap>snap or cap>orig or us>=1000000: raise ValueError('invalid record length/timestamp')
            b=f.read(cap)
            if len(b)!=cap: raise ValueError('short record')
            n+=1
            yield n,sec,us,cap,orig,b

def decode(b,orig):
    def otherwise(label): return {'status':label}
    if len(b)<14: return otherwise('incomplete Ethernet header')
    et=struct.unpack_from('!H',b,12)[0]; off=14; vlan=None
    if et==0x8100:
        if len(b)<18: return otherwise('incomplete VLAN header')
        tci,et=struct.unpack_from('!HH',b,14);vlan=tci&0xfff;off=18
    if et!=0x0800: return {'status':'non-IPv4', 'ethertype':hex(et),'vlan':vlan}
    if len(b)<off+20 or b[off]>>4!=4: return otherwise('incomplete or invalid IPv4 header')
    ihl=(b[off]&15)*4;total=struct.unpack_from('!H',b,off+2)[0]
    if ihl<20 or total<ihl or off+total>orig: return otherwise('invalid IPv4 length')
    if len(b)<off+ihl: return otherwise('incomplete IPv4 options')
    frag=struct.unpack_from('!H',b,off+6)[0]
    if frag&0x3fff: return otherwise('IPv4 fragmented; unsupported by this exercise')
    proto=b[off+9];src=str(ipaddress.IPv4Address(b[off+12:off+16]));dst=str(ipaddress.IPv4Address(b[off+16:off+20]))
    pos=off+ihl; end=off+total
    base=dict(status='parsed',vlan=vlan,src=src,dst=dst,protocol=proto)
    if proto==6:
        if total<ihl+20 or len(b)<pos+20: return otherwise('incomplete TCP header')
        sp,dp,seq,ack=struct.unpack_from('!HHII',b,pos);thl=(b[pos+12]>>4)*4
        if thl<20 or pos+thl>end or len(b)<pos+thl: return otherwise('invalid or incomplete TCP header length')
        p=b[pos+thl:min(end,len(b))]
        return dict(base,sport=sp,dport=dp,seq=seq,ack=ack,flags=f'0x{b[pos+13]:02x}',payload_expected=end-pos-thl,payload_captured=len(p))
    if proto==17:
        if total<ihl+8 or len(b)<pos+8:return otherwise('incomplete UDP header')
        sp,dp,udplen=struct.unpack_from('!HHH',b,pos)
        if udplen<8 or udplen>end-pos:return otherwise('invalid UDP length')
        return dict(base,sport=sp,dport=dp,payload_expected=udplen-8,payload_captured=max(0,min(pos+udplen,len(b))-(pos+8)))
    return base

def canonical(tenant,proto,src,sport,dst,dport):
    # Keep endpoint address paired with its port. Include IP family.
    a=(ipaddress.ip_address(src).version,ipaddress.ip_address(src).packed.hex(),sport)
    b=(ipaddress.ip_address(dst).version,ipaddress.ip_address(dst).packed.hex(),dport)
    return (tenant,proto,*sorted((a,b)))

def assign(key,n):
    if n<1: raise ValueError('pool must not be empty')
    return int.from_bytes(hashlib.sha256(repr(key).encode()).digest()[:8],'big')%n

def main():
    p=argparse.ArgumentParser();p.add_argument('pcap',type=Path);p.add_argument('--sensors',type=int,default=2);args=p.parse_args()
    total=truncated=parsed=0;flows=set()
    for n,sec,us,cap,orig,b in read_pcap(args.pcap):
        total+=1; truncated+=cap<orig; d=decode(b,orig)
        if 'sport' in d:
            parsed+=1; k=canonical(d['vlan'],d['protocol'],d['src'],d['sport'],d['dst'],d['dport']);flows.add(k)
            d['sensor']=assign(k,args.sensors)+1
        print(f'{n:02d} time={sec}.{us:06d} captured={cap} original={orig} {d}')
    print(f'records={total} truncated={truncated} transport_parsed={parsed} canonical_flows={len(flows)}')

if __name__=='__main__':main()
