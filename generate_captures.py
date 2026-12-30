#!/usr/bin/env python3
"""Build original, deterministic Ethernet PCAP files for offline education.
No live traffic, no sockets, no external dependencies. All addresses are
documentation addresses and locally administered fictional MAC addresses.
"""
from pathlib import Path
import struct, ipaddress
OUT=Path(__file__).resolve().parent / 'captures'
OUT.mkdir(exist_ok=True)
A='192.0.2.10'; B='192.0.2.20'; AMAC=bytes.fromhex('02000000000a'); BMAC=bytes.fromhex('020000000014')
BASE=1700000000

def checksum(data):
    if len(data)%2: data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16: total=(total&0xffff)+(total>>16)
    return (~total)&0xffff

def ip4(src,dst,proto,payload,ident):
    a=ipaddress.IPv4Address(src).packed; b=ipaddress.IPv4Address(dst).packed
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident,0x4000,64,proto,0,a,b)
    return h[:10]+struct.pack('!H',checksum(h))+h[12:]+payload

def ether(src,dst,etype,payload,vlan=None):
    h=dst+src+struct.pack('!H',etype) if vlan is None else dst+src+struct.pack('!HHH',0x8100,vlan,etype)
    return (h+payload).ljust(60,b'\0')  # no FCS; ordinary Ethernet minimum prior to FCS

def tcp(src,dst,sp,dp,seq,ack,flags,data=b'',ident=1,vlan=None):
    a=ipaddress.IPv4Address(src).packed; b=ipaddress.IPv4Address(dst).packed
    h=struct.pack('!HHIIBBHHH',sp,dp,seq,ack,0x50,flags,32768,0,0)
    pseudo=struct.pack('!4s4sBBH',a,b,0,6,len(h)+len(data))
    h=h[:16]+struct.pack('!H',checksum(pseudo+h+data))+h[18:]
    return ether(AMAC if src==A else BMAC,BMAC if dst==B else AMAC,0x0800,ip4(src,dst,6,h+data,ident),vlan)

def udp(src,dst,sp,dp,data,ident):
    a=ipaddress.IPv4Address(src).packed; b=ipaddress.IPv4Address(dst).packed
    h=struct.pack('!HHHH',sp,dp,8+len(data),0)
    c=checksum(struct.pack('!4s4sBBH',a,b,0,17,len(h)+len(data))+h+data) or 0xffff
    h=h[:6]+struct.pack('!H',c)
    return ether(AMAC if src==A else BMAC,BMAC if dst==B else AMAC,0x0800,ip4(src,dst,17,h+data,ident))

def arp(reply):
    sa,da=(BMAC,AMAC) if reply else (AMAC,b'\xff'*6)
    sip,dip=(B,A) if reply else (A,B)
    tha=AMAC if reply else b'\0'*6
    payload=struct.pack('!HHBBH6s4s6s4s',1,0x0800,6,4,2 if reply else 1,sa,ipaddress.IPv4Address(sip).packed,tha,ipaddress.IPv4Address(dip).packed)
    return ether(sa,da,0x0806,payload)

def write_pcap(name,records,snap=65535):
    with open(OUT/name,'wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,snap,1))
        for micros,frame in records:
            data=frame[:snap]
            f.write(struct.pack('<IIII',BASE+micros//1000000,micros%1000000,len(data),len(frame)))
            f.write(data)

def session(vlan=None):
    req=b'GET /status HTTP/1.1\r\nHost: demo.test\r\nConnection: close\r\n\r\n'
    resp=b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK\n'
    ca=1001+len(req); sa=5001+len(resp)
    rows=[
      (0,A,B,51000,80,1000,0,0x02,b''),
      (1000,B,A,80,51000,5000,1001,0x12,b''),
      (2000,A,B,51000,80,1001,5001,0x10,b''),
      (3000,A,B,51000,80,1001,5001,0x18,req),
      (4000,B,A,80,51000,5001,ca,0x10,b''),
      (15000,B,A,80,51000,5001,ca,0x18,resp),
      (16000,A,B,51000,80,ca,sa,0x10,b''),
      (18000,A,B,51000,80,ca,sa,0x11,b''),
      (19000,B,A,80,51000,sa,ca+1,0x11,b''),
      (20000,A,B,51000,80,ca+1,sa+1,0x10,b'')]
    return [(m,tcp(s,d,sp,dp,seq,ack,fl,dat,i+1,vlan)) for i,(m,s,d,sp,dp,seq,ack,fl,dat) in enumerate(rows)]

r=session()
write_pcap('01-complete-http.pcap',r)
write_pcap('02-missing-request.pcap',[x for i,x in enumerate(r) if i!=3])
write_pcap('03-one-direction.pcap',[x for i,x in enumerate(r) if i in (0,2,3,6,7,9)])
write_pcap('04-sliced-http.pcap',r,54)
write_pcap('05-vlan-http.pcap',session(100))
write_pcap('06-overlapping-copy.pcap',sorted(r+[(r[3][0]+100,r[3][1])],key=lambda t:t[0]))
qname=b'\x04demo\x04test\0'
question=qname+struct.pack('!HH',1,1)
query=struct.pack('!HHHHHH',0x1234,0x0100,1,0,0,0)+question
answer=struct.pack('!HHHHHH',0x1234,0x8180,1,1,0,0)+question+b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+ipaddress.IPv4Address(B).packed
write_pcap('07-arp-dns.pcap',[(0,arp(False)),(1000,arp(True)),(2000,udp(A,B,52000,53,query,100)),(4000,udp(B,A,53,52000,answer,101))])
print('Generated seven synthetic offline captures in',OUT)
