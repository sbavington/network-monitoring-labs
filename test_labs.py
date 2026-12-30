#!/usr/bin/env python3
"""Independent record and protocol checks for the synthetic examples."""
import struct,ipaddress
from pathlib import Path
from inspect_capture import read_pcap,decode,canonical,assign

def check_sum(data):
    if len(data)%2:data+=b'\0'
    v=sum(int.from_bytes(data[k:k+2],'big') for k in range(0,len(data),2))
    while v>0xffff:v=(v&0xffff)+(v>>16)
    return v==0xffff

root=Path(__file__).parent/'captures'
counts={'01-complete-http.pcap':10,'02-missing-request.pcap':9,'03-one-direction.pcap':6,'04-sliced-http.pcap':10,'05-vlan-http.pcap':10,'06-overlapping-copy.pcap':11,'07-arp-dns.pcap':4}
for name,expected in counts.items():
    r=list(read_pcap(root/name)); assert len(r)==expected,(name,len(r))
    for _,_,_,cap,orig,b in r:
        assert cap<=orig
        et=int.from_bytes(b[12:14],'big');off=18 if et==0x8100 else 14
        if et==0x8100: et=int.from_bytes(b[16:18],'big')
        if et!=0x0800:continue
        hlen=(b[off]&15)*4;total=int.from_bytes(b[off+2:off+4],'big');assert check_sum(b[off:off+hlen])
        if cap>=off+total:
            proto=b[off+9];pseudo=b[off+12:off+20]+bytes([0,proto])+struct.pack('!H',total-hlen)
            assert check_sum(pseudo+b[off+hlen:off+total]),(name,proto)
    print('PASS',name,len(r),'records')
rows=list(read_pcap(root/'01-complete-http.pcap'))
decoded=[decode(x[-1],x[-2]) for x in rows]
assert decoded[0]['flags']=='0x02' and decoded[1]['flags']=='0x12' and decoded[2]['flags']=='0x10'
assert decoded[4]['ack']==decoded[3]['seq']+decoded[3]['payload_expected']
assert decoded[6]['ack']==decoded[5]['seq']+decoded[5]['payload_expected']
ks={canonical(d['vlan'],d['protocol'],d['src'],d['sport'],d['dst'],d['dport']) for d in decoded};assert len(ks)==1
key=ks.pop();assert assign(key,2)==assign(key,2)
assert canonical(100,6,'192.0.2.10',51000,'192.0.2.20',80)==canonical(100,6,'192.0.2.20',80,'192.0.2.10',51000)
assert canonical(100,6,'192.0.2.10',51000,'192.0.2.20',80)!=canonical(101,6,'192.0.2.10',51000,'192.0.2.20',80)
sliced=[decode(x[-1],x[-2]) for x in read_pcap(root/'04-sliced-http.pcap')]
assert sliced[3]['payload_expected']>0 and sliced[3]['payload_captured']==0
assert sliced[5]['payload_expected']>0 and sliced[5]['payload_captured']==0
print('PASS handshake, byte acknowledgments, symmetric flow keys, tenant identity, payload slicing')
