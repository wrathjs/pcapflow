# pcapflow

Turn a `.pcap` / `.pcapng` capture into JSONL network flows.

One line per flow. Zeek-style TCP states. DNS query names and TLS SNI decoded from the plaintext. Built for SOC triage, network forensics, and anyone who wants a capture as data instead of a GUI.

## why

A pcap is a pile of packets. What an analyst actually wants is a list of conversations — who talked to who, how much, how it started, how it ended, and what they asked for.

pcapflow reads a capture and hands you that list as JSONL: one flow per line, canonical 5-tuple, byte and packet counts both directions, TCP state, DNS names, TLS SNI. Pipe it to `jq`, feed it to a SIEM, load it in a notebook, grep it.

No daemon, no config file, no external services. One dependency (`dpkt`), one command.

## install

From PyPI:

```bash
pip install pcapflow
```

Editable from a clone:

```bash
git clone https://github.com/wrathjs/pcapflow.git
cd pcapflow
pip install -e .[dev]
```

`[dev]` pulls `pytest` and `ruff` for running the tests and the linter.

## use

Point it at a capture:

```bash
pcapflow capture.pcap
```

Write to a file and print a summary:

```bash
pcapflow capture.pcap -o flows.jsonl --stats
```

`--stats` prints flow count and total bytes to stderr, so stdout stays clean jsonl:

```
flows: 1
bytes: 54
```

Each line on stdout is one flow:

```json
{"proto":"tcp","src_ip":"10.0.0.1","src_port":40000,"dst_ip":"10.0.0.2","dst_port":80,"start_ts":1000.0,"end_ts":1000.0,"packets_fwd":1,"packets_rev":0,"bytes_fwd":54,"bytes_rev":0,"tcp_flags":2,"tcp_state":"S0","dns_queries":[],"tls_sni":null}
```

Then do something with it:

```bash
# top talkers by total bytes
pcapflow capture.pcap | jq -r '[.src_ip, (.bytes_fwd + .bytes_rev)] | @tsv' | sort -k2 -n -r | head

# every DNS name in the capture
pcapflow capture.pcap | jq -r '.dns_queries[]' | sort -u

# all SNI hosts contacted
pcapflow capture.pcap | jq -r '.tls_sni // empty' | sort -u
```

## what it does

- **Canonical 5-tuple flow keying.** Reply traffic folds into the same flow. The lower `(ip, port)` pair is treated as forward, so direction is consistent no matter which side spoke first.
- **Zeek-style TCP states.** `S0` syn no reply, `SF` clean close (syn + fin), `REJ` reset (syn + rst), `OTH` anything else. Analysts read these without a legend.
- **Idle timeout splits flows.** A reused 5-tuple after 120 seconds of silence becomes a new flow. Configurable with `--idle-timeout`.
- **DNS.** UDP/53 query names decoded into `dns_queries`. No response parsing, just what was asked.
- **TLS SNI.** TCP/443 ClientHello SNI decoded into `tls_sni`. No decryption — just the plaintext field the client sends on purpose.
- **Capture formats.** pcap and pcapng. Link types: Ethernet, raw IP, Linux SLL.

## flags

| flag | default | meaning |
|---|---|---|
| `-o, --output` | stdout | write jsonl to a file instead |
| `--idle-timeout` | `120.0` | seconds of silence before a flow closes |
| `--stats` | off | print flow/byte summary to stderr |

## library

```python
from pcapflow import extract_flows

for flow in extract_flows("capture.pcap", idle_timeout=120.0):
    print(flow.to_dict())
```

`extract_flows` is a generator — it streams the capture, never loads the whole thing into memory.

`Flow` fields:

| field | meaning |
|---|---|
| `key` | proto + canonical 5-tuple (`src_ip`, `src_port`, `dst_ip`, `dst_port`) |
| `start_ts` / `end_ts` | first and last packet timestamp, epoch float |
| `packets_fwd` / `packets_rev` | packet counts by direction |
| `bytes_fwd` / `bytes_rev` | byte counts by direction |
| `tcp_flags` | OR of all TCP flags seen |
| `tcp_state` | `S0`, `SF`, `REJ`, `OTH` |
| `dns_queries` | decoded UDP/53 query names |
| `tls_sni` | decoded ClientHello SNI, or `null` |

## build from source

```bash
pip install -e .[dev]
pytest -q
```

## limits

- No TCP stream reassembly — it reports flows, not payloads.
- No IP fragment reassembly — fragmented datagrams are counted but not reassembled.
- No HTTP host extraction yet — plaintext HTTP is counted as a flow, no header decode.
- DNS is query names only, not answers.
- pcapng: multiple interfaces are read sequentially; per-interface link types are not tracked separately.

These are deliberate v0.1 scope calls, not bugs. Each is a clean follow-up.

## license

MIT — see [LICENSE](LICENSE).
