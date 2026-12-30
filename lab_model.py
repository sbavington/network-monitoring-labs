"""Original, deterministic network monitoring teaching models.
No live traffic, external endpoints, packet transmission, or privileged operations.
"""
from pathlib import Path
import struct, ipaddress
from collections import Counter
from inspect_capture import read_pcap, decode, canonical, assign

ROOT = Path(__file__).resolve().parent
FILES = {
    1: '01-complete-http.pcap', 2: '02-missing-request.pcap',
    3: '03-one-direction.pcap', 4: '04-sliced-http.pcap',
    5: '05-vlan-http.pcap', 6: '06-overlapping-copy.pcap',
    7: '07-arp-dns.pcap'
}
LABS = [
    dict(id=1,title='Complete TCP conversation',objective='Reconstruct transport establishment, HTTP exchange, acknowledgments and close.',
         tasks=['Select the first three records. Identify SYN, SYN-ACK and ACK, directions and absolute sequence numbers.',
                'Inspect the request and response. What resource was requested and what did the server report?',
                'Calculate the sequence number after each data segment. Compare it with the peer acknowledgment.',
                'Identify the connection teardown. Explain what a handshake does and does not prove.'],
         answer='10 records; 1 canonical flow; request GET /status; response HTTP 200 OK. SYN sequences 1000 and 5000. Payload bytes advance sequence numbers; SYN and FIN each consume one sequence number.'),
    dict(id=2,title='A missing capture record',objective='Distinguish an observation gap from a failed production transaction.',
         tasks=['Compare this capture with Lab 1; identify the missing request and sequence range.',
                'Find the later acknowledgment of the request bytes.', 'Can the original content be reconstructed from this trace alone?',
                'Explain what additional evidence would establish why a record is missing.'],
         answer='9 records, with the request absent. The server acknowledgment and reply remain. This is a deliberately removed observation, not proof of packet loss on the production network.'),
    dict(id=3,title='One direction only',objective='Recognize asymmetric observation and the limits of one-sided state.',
         tasks=['Count the records and inspect address/port direction.', 'Is the SYN-ACK present?', 'Find the request, then identify missing server evidence.', 'Describe a validation test for both directions.'],
         answer='6 client-to-server records; no server-to-client packets. The capture cannot directly establish server response content. The production conversation may have occurred normally.'),
    dict(id=4,title='Snaplen and evidence quality',objective='Compare captured length with original length and identify missing payload.',
         tasks=['Compare captured and original lengths.', 'Find the records whose TCP payload was expected but not captured.',
                'Explain what remains visible to flow analysis.', 'Why would 54 bytes not preserve these same layers if a VLAN or tunnel were present?'],
         answer='10 records, each truncated to 54 bytes. The data-bearing request and response have zero captured TCP payload. An Ethernet VLAN tag shifts IPv4 by four bytes; tunnels and variable headers change offsets.'),
    dict(id=5,title='VLAN-aware parsing and offsets',objective='Inspect 802.1Q tags and preserve tenant context.',
         tasks=['Find the VLAN identifier and IPv4 header offset.', 'Compare with the untagged Lab 1.', 'Why is the same five-tuple not necessarily the same conversation in a multitenant network?', 'Try the tenant-context toggle in Lab 8.'],
         answer='10 records, VLAN 100, one canonical flow; IPv4 starts at offset 18 versus 14 untagged. A VLAN or tenant identifier must be scoped to the relevant domain.'),
    dict(id=6,title='Duplicate observations',objective='Identify byte-identical observation copies without assuming a retransmission.',
         tasks=['Find the duplicate client request using sequence, payload, timestamp and raw bytes.',
                'Calculate the time between the two copies.', 'Inspect the subsequent acknowledgment.', 'What independent evidence would distinguish duplication from a retransmission?'],
         answer='11 records. The deliberately duplicated requests differ by 100 us in timestamp and have identical frame bytes. In a real trace the same pattern alone does not prove the cause.'),
    dict(id=7,title='From ARP to DNS',objective='Inspect address resolution and a benign DNS exchange.',
         tasks=['Select ARP request and check its broadcast destination.', 'Determine the returned IP/MAC mapping.', 'Compare the DNS query and response ID, name, ports and timing.', 'Does a DNS answer prove the application is reachable?'],
         answer='4 records: 2 ARP, 2 DNS/UDP. DNS transaction 0x1234 for demo.test, response 192.0.2.20. ARP and DNS answer different questions; neither proves service availability.'),
    dict(id=8,title='Canonical flow assignment',objective='Test bidirectional flow affinity, tenant identity and distribution skew.',
         tasks=['Vary the hypothetical pool from 2 to 4 sensors.', 'Confirm reverse directions use the same key.',
                'Disable tenant context; compare distinct flow count for the overlapping tenant pair.',
                'Compare flow count with Mbps on each sensor. Explain why equal flow counts do not guarantee equal loading.'],
         answer='Sorting endpoint pairs yields a symmetric key. Omitting tenant identity merges the two overlapping TCP conversations. Pool membership can change assignments; elephant flows create byte-rate skew.'),
    dict(id=9,title='Capacity and burst analysis',objective='Calculate frame rate, excess buffer requirements and stage-specific observation loss.',
         tasks=['Use default 25 Gbps, 64 B frames, 20 B overhead: calculate per-direction and two-direction Mpps.',
                'Use 34 Gbps offered, 25 Gbps output, 40 ms burst. Find excess MB.',
                'Check four 12 Gbps tools with a 32 Gbps target under N+1 failure.',
                'Set stage packet counts; zero sensor drops does not imply upstream completeness.'],
         answer='37.202 Mpps per direction, 74.405 Mpps combined; 45 MB excess; three tools healthy, four for rate-only N+1. Stage example: mirror loses 12,000 and broker loses 5,000 even if sensor drops zero.'),
    dict(id=10,title='Visibility architecture design review',objective='Build a reference observation plan and explicitly document blind spots and failure tests.',
         tasks=['Choose observation points and enter link rates and copy rates.', 'Configure broker inputs, NDR outputs and selective forensic path.',
                'Specify both-direction/tenant evidence and an unobservable path.', 'Set acceptance tests for sensor or broker failure and inline IPS bypass.', 'Download the design as a local submission.'],
         answer='A strong design documents the observation scope, both directions, tenant context, peak capacity and independent counters. It identifies gaps and complements them with other telemetry; tests failover and inline behavior separately.')
]

def mac(raw):
    return ':'.join(f'{v:02x}' for v in raw)

def dns_name(payload, pos=12):
    labels=[]
    while pos < len(payload):
        n=payload[pos]
        pos+=1
        if n == 0: return '.'.join(labels), pos
        if n>63 or pos+n>len(payload): raise ValueError('invalid DNS question')
        labels.append(payload[pos:pos+n].decode('ascii','replace'));pos+=n
    raise ValueError('incomplete DNS question')

def layer_fields(raw, d):
    et = int.from_bytes(raw[12:14], 'big')
    fields={'ethernet_source':mac(raw[6:12]),'ethernet_destination':mac(raw[:6]), 'ethertype':f'0x{et:04x}'}
    label='Ethernet'
    if et == 0x8100 and len(raw)>=18: et=int.from_bytes(raw[16:18],'big')
    if et == 0x0806 and len(raw)>=42:
        opcode=int.from_bytes(raw[20:22],'big')
        fields.update(arp_operation={1:'request',2:'reply'}.get(opcode,str(opcode)),
                      sender_mac=mac(raw[22:28]),sender_ip=str(ipaddress.IPv4Address(raw[28:32])),
                      target_mac=mac(raw[32:38]),target_ip=str(ipaddress.IPv4Address(raw[38:42])))
        return 'ARP',fields,b''
    if et != 0x0800 or 'sport' not in d: return label,fields,b''
    off=18 if int.from_bytes(raw[12:14],'big')==0x8100 else 14
    iphlen=(raw[off]&15)*4; pos=off+iphlen
    fields.update(ip_header_offset=off,ip_header_bytes=iphlen,ip_total_length=int.from_bytes(raw[off+2:off+4],'big'))
    end=min(off+fields['ip_total_length'],len(raw))
    if d['protocol']==6:
        thl=(raw[pos+12]>>4)*4
        fields['tcp_header_bytes']=thl
        bits=int(d['flags'],16)
        flags=[s for b,s in [(0x02,'SYN'),(0x10,'ACK'),(0x08,'PSH'),(0x01,'FIN'),(0x04,'RST'),(0x20,'URG')] if bits&b]
        fields['tcp_flags']=' '.join(flags)
        body=raw[pos+thl:end]
        label='TCP'
        if body.startswith(b'GET '): label='HTTP request'
        elif body.startswith(b'HTTP/'): label='HTTP response'
        return label,fields,body
    if d['protocol']==17:
        body=raw[pos+8:min(end,pos+int.from_bytes(raw[pos+4:pos+6],'big'))]
        if 53 in (d['sport'],d['dport']) and len(body)>=12:
            try:
                question,qend=dns_name(body)
                fields.update(dns_id=f'0x{int.from_bytes(body[:2],"big"):04x}',dns_question=question,
                              dns_response=bool(body[2]&0x80))
                # Restricted to the deterministic A-record example.
                if fields['dns_response'] and len(body)>=qend+20 and body[qend+4:qend+6]==b'\xc0\x0c':
                    fields['dns_answer']=str(ipaddress.IPv4Address(body[qend+16:qend+20]))
                label='DNS response' if fields['dns_response'] else 'DNS query'
            except ValueError:
                label='UDP (unparsed DNS)'
            return label,fields,body
        return 'UDP',fields,body
    return label,fields,b''

def inspect(lab_id):
    path=ROOT/'captures'/FILES[lab_id]; rows=[]; flows=set(); first=None
    for n, sec, us, cap, orig, raw in read_pcap(path):
        stamp=sec*1_000_000+us
        if first is None:first=stamp
        d=decode(raw,orig); label,fields,body=layer_fields(raw,d)
        if 'sport' in d:
            flows.add(canonical(d.get('vlan'),d['protocol'],d['src'],d['sport'],d['dst'],d['dport']))
        rows.append(dict(number=n,time_us=stamp-first,captured=cap,original=orig,label=label,
                         fields={**d,**fields},text=body.decode('ascii','replace'),hex=raw.hex(' ')))
    return dict(file=path.name,records=rows,summary=dict(records=len(rows),truncated=sum(r['captured']<r['original'] for r in rows),
                transport=sum('sport' in r['fields'] for r in rows),flows=len(flows)))

# The overlapping pair shares addresses and ports on distinct observation contexts.
DEMO_FLOWS = [
    ('Tenant A','192.0.2.10',51000,'192.0.2.20',80,700),
    ('Tenant B','192.0.2.10',51000,'192.0.2.20',80,400),
    ('Tenant A','192.0.2.11',51001,'192.0.2.20',443,40),
    ('Tenant A','192.0.2.12',51002,'192.0.2.20',443,10),
    ('Tenant B','192.0.2.13',51003,'192.0.2.21',443,20),
    ('Tenant B','192.0.2.14',51004,'192.0.2.22',443,30),
]
def affinity(pool=2, context=True):
    if not 1<=pool<=16: raise ValueError('sensor count must be 1–16')
    seen=set(); rows=[]; loads=[dict(sensor=i+1,flows=0,mbps=0) for i in range(pool)]
    for tenant,src,sp,dst,dp,mbps in DEMO_FLOWS:
        key=canonical(tenant if context else None,6,src,sp,dst,dp)
        sensor=assign(key,pool)+1
        reverse=assign(canonical(tenant if context else None,6,dst,dp,src,sp),pool)+1
        if key not in seen: loads[sensor-1]['flows']+=1
        loads[sensor-1]['mbps']+=mbps
        seen.add(key)
        rows.append(dict(tenant=tenant,source=f'{src}:{sp}',destination=f'{dst}:{dp}',mbps=mbps,sensor=sensor,reverse=reverse))
    return dict(pool=pool,context=context,unique_flows=len(seen),flows=rows,loads=loads)

def capacity(rate=25,frame=64,overhead=20,offered=34,egress=25,burst=40,tool_rate=12,target=32,tools=4,source=100000,mirror=88000,broker=83000,sensor=83000):
    import math
    vals=[rate,frame,overhead,offered,egress,burst,tool_rate,target,tools,source,mirror,broker,sensor]
    if not all(math.isfinite(x) and x>=0 for x in vals) or frame<64 or overhead<0 or frame+overhead==0 or tool_rate<=0 or tools<1:
        raise ValueError('nonnegative finite values, frame >= 64, tool capacity and tool count > 0 required')
    if not all(int(n)==n for n in (tools,source,mirror,broker,sensor)) or not source>=mirror>=broker>=sensor:
        raise ValueError('stage counts must be whole numbers, nonnegative and nonincreasing')
    per_dir=rate*1000/(8*(frame+overhead)); healthy=math.ceil(target/tool_rate)
    return dict(mpps=per_dir,both_mpps=per_dir*2,buffer_mb=max(0,offered-egress)*burst/8,
                healthy_tools=healthy,nplus1_tools=healthy+1,remaining_gbps=max(0,tools-1)*tool_rate,
                nplus1_ok=(tools-1)*tool_rate>=target,stage_loss={'mirror':source-mirror,'broker':mirror-broker,'sensor':broker-sensor},
                total_loss=source-sensor,loss_percent=(100*(source-sensor)/source if source else 0))
