# Network Monitoring Labs

Companion laboratory simulator for Stephen Bavington's *Network Monitoring and Security: From Ethernet Hubs to FPGA-Accelerated Inspection*. Edition 1.0.0 (first edition).

This is an original, vendor-neutral, deterministic education project. It includes the seven synthetic captures referenced in Appendix F, a local packet explorer, a configurable flow-affinity model, an engineering calculator, and a design worksheet. It never transmits the captured packets, discovers a real network, or contains customer data, real credentials, or attack traffic. It is not a production IDS or packet broker.

## Quick start (macOS, Windows or Linux)

Install Docker Desktop with Compose v2, or Docker Engine with the Compose plugin. Docker Desktop supports Apple silicon; the project uses a multiarchitecture Python base image. The first build requires Internet access to retrieve that image; the running lab does not contact external services.

Clone the repository or extract the author-provided ZIP package, then open a terminal in that directory:

```bash
docker compose version
docker compose up --build -d
docker compose ps
```

Open **http://127.0.0.1:8080** in your browser. The web UI listens only on the host's loopback address through Compose. No privileged containers, host network, host mounts, runtime package downloads, or real capture interfaces are used. The container runs as a non-root user with a read-only filesystem.

If the port is already in use, edit the first host port in `compose.yaml` (for example, `127.0.0.1:8081:8080`), then open the corresponding URL. Stop with:

```bash
docker compose down
```

If Docker is unavailable, the same offline application can run from the source directory using local Python 3.11+:

```bash
python3 lab_server.py
```

Stop the fallback server with Ctrl-C. Do not expose the teaching service to a public interface.

## The ten labs

| Lab | Exercise | How to use the simulator |
|---|---|---|
| 1 | Complete TCP conversation | Inspect records 1–3, request, reply and FIN/ACK. Click each packet to inspect fields, payload and raw bytes. |
| 2 | Missing capture record | Compare against Lab 1; identify gap and ACK. |
| 3 | One direction only | Identify the client-only observation, missing SYN-ACK and reply. |
| 4 | Snaplen and evidence quality | Compare captured/original lengths and expected/captured payload. |
| 5 | VLAN-aware parsing | Check VLAN 100 and IP offset 18; compare Lab 1's offset 14. |
| 6 | Duplicate observations | Compare byte-identical requests and timestamps (100 microseconds apart). |
| 7 | ARP and DNS | Examine ARP request/reply and UDP/DNS transaction, address and MAC. |
| 8 | Canonical flow assignment | Change pool size, toggle tenant context, compare reverse-direction assignment and sensor byte-rate skew. |
| 9 | Capacity and burst analysis | Calculate Mpps, ideal excess buffer, rate-only N+1 and stage gaps. |
| 10 | Architecture design | Select collection points, choose TAP/SPAN/virtual mirror or flow records, size the broker and tool outputs, document acceptance and failure cases, export a JSON submission. |

The individual task lists and self-checks are inside the simulator and the book. The browser remembers self-marked completion locally; check answers only after attempting an exercise. The design worksheet downloads a local JSON file and is not submitted to an external server. Non-complete worksheets can still be exported as drafts.

### Wireshark

Download each original capture using the lab's Download PCAP button, or open the files in the repository's `captures/` directory. In Wireshark, open a local file rather than starting a live capture. Useful display filters include `tcp`, `http`, `vlan`, `arp`, and `dns`. Use absolute TCP sequence numbers when comparing the book's sequence examples; Wireshark may display relative numbers by default.

These are synthetic, classic Ethernet PCAP files without FCS. Please also use Wireshark to independently validate the limited teaching decoder.

### Container CLI

```bash
docker compose exec labs python test_labs.py
docker compose exec labs python -m unittest discover -s tests
docker compose exec labs python inspect_capture.py captures/01-complete-http.pcap
docker compose exec labs python inspect_capture.py captures/05-vlan-http.pcap --sensors 3
```

You can read all seven files using the CLI. For Lab 8, vary the sensor count. The browser's tenant model has two examples sharing the same five-tuple and retains context independently of their addresses. To regenerate the deterministic captures, run `python3 generate_captures.py` from a writable source checkout on your host, not the read-only running container. The generator writes only the `captures/` directory.

### Automated tests

```bash
python3 test_labs.py
python3 -m unittest discover -s tests
node tests/test_design.js  # optional JavaScript logic test; requires Node.js
```

The tests verify all seven record counts, complete-transport checksums, SYN/ACK arithmetic, payload presence and capture slicing, VLAN offset, duplication interval, ARP/DNS decoding, symmetric flow assignment, tenant collision, Mpps, buffering, N+1 and stage-counter behavior. The optional `tests/browser_smoke.py` uses Playwright and Chromium on a test host to exercise the student UI. Start the server on port 8085 for this test; use LAB_BASE / CHROMIUM environment variables to change defaults.

## Engineering limits

* The packet explorer supports only the deliberately narrow Ethernet/IPv4/TCP/UDP/ARP/DNS examples in the included captures, not arbitrary production protocols or packet formats.
* Lab 8 is a teaching hash model, not any vendor's proprietary algorithm. It does not produce a live packet-broker data plane.
* Lab 9 uses decimal units; minimum frame occupancy is normally 84 bytes at the modeled Ethernet MAC/PHY boundary. Actual hardware accounting and burst buffer behavior differ.
* Lab 10 estimates rate and identifies incomplete design worksheets. It does not validate production equipment, network reachability or security policy. The student must substantiate the assumptions.
* This project is intended to accompany the book and be used by readers in a local learning environment. No separate open-source redistribution license has been selected.

Author: Stephen Bavington. No employer affiliation or endorsement implied.
