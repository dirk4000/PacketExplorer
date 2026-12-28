# v0.13.0 private staging reference comparison

The [Ubuntu CI run with tshark 4.6.4](https://github.com/dirk4000/PacketExplorer/actions/runs/52164539961) read all six synthetic captures from a temporary directory permitted by the runner's AppArmor profile. The raw comparison recorded 1,210 matches and 71 differences. Rechecking the artifact against the independent wire evidence confirmed 63 TRDP zero-version differences, four omitted OPC UA midstream header fields, and four reassembled S7 fields on the physical completion frame. The existing field, fixture and wire predicates apply to the observed 4.6.4 results. Raw differences remain in the reports alongside their adjudications.

# RC135 extension

Independent wire oracle on all 95 bundled captures including archived examples: 42,601 frames parsed, 379,641 independent value/span pairs across 85 captures with applicable fields, no discrepancies. All frames are checked for invalid detail spans and metadata, but the oracle is limited to the supported physical headers described below. External tshark remains pending locally. Windows: `tests/Run-Reference-Tests.cmd` (auto-detect Wireshark) or pass `--tshark "C:\Program Files\Wireshark\tshark.exe"`. Reports contain no raw values.

# Independent capture validation

PacketExplorer's release validation has three distinct layers:

1. **Independent wire oracle**: read packet bytes at separately calculated Ethernet/VLAN, IPv4, TCP/UDP and selected application-header offsets, then compare values and exact highlighted spans against the production decoder. Check every emitted detail span remains within the captured frame.
2. **Synthetic application tests**: exercise the production assembly, decode, index, transactions and filter routines on bundled deterministic captures. These include S7 COTP/TCP fragmentation, OPC UA midstream recovery, security assumptions, TRDP fields and truncations.
3. **External reference comparison**: run installed Wireshark CLI (`tshark`) on the same local capture. This is a separate pending gate; a successful wire oracle is not proof of Wireshark parity.

## Run locally

Requires Node.js (the project CI uses Node 22) and optionally an installed `tshark` executable. Neither the capture nor the output is uploaded.

```sh
node tools/validate-capture.mjs tests/fixtures/continuous-trdp.pcap --wire-only
node tools/validate-capture.mjs capture.pcapng --require-reference > reference-result.json
```

For Windows installations where tshark is not on PATH, pass its actual executable location:

```powershell
node tools/validate-capture.mjs capture.pcapng --tshark "C:\Program Files\Wireshark\tshark.exe" --require-reference > reference-result.json
```

The script accepts a single PCAP/PCAPNG regular file up to 128 MiB and processes at most 100,000 frames. A smaller prefix can be requested with `--max-frames 10000`; the report identifies whether it stopped at a prefix. A prefix is not evidence that the whole file was parsed. It invokes only the local tshark executable, with name resolution and TCP desegmentation disabled, no shell interpolation and a two-minute subprocess timeout. The command uses the local tshark installation's normal dissection preferences; compare default native ports and record any environment-dependent custom dissectors/configuration separately.

## Interpreting the report

- `wire.checked`: independent scalar values and exact physical byte-span assertions on Ethernet/IPv4, unfragmented TCP/UDP, supported known-port TRDP PD, OPC UA transport or S7 header. The oracle deliberately skips unsupported link types, IPv6 transport, fragmentation, tunnels and unsupported or incomplete application headers. It does not assert protocol completeness.
- `wire.issueCount`: out-of-frame detail spans, raw value or range mismatches, or metadata discrepancies.
- `reference.status`: unavailable, not-requested, field-catalog-failed, reference-run-failed, no-supported-fields, empty-capture or compared.
- `reference.totals`: actual normalized scalar matches/mismatches, values present on only one side, ambiguous repeated values, invalid representations and frame-alignment problems. No matches for a protocol means that protocol is **not validated**. The report lists coverage per field. Repeated/reassembled fields, heuristic detection and custom ports can yield different physical placement; do not silently treat them as matches.
- `reference.unsupported`: mapping fields absent from the installed tshark field catalog, never counted as matches.
- Exit 0: no wire or comparable reference-value failure; without strict mode an unavailable reference is still incomplete. Exit 1: a wire, comparable reference-value, representation or frame alignment discrepancy, or an execution error. Exit 2 with `--require-reference`: reference unavailable, absent/repeated fields, or incomplete reference catalog. Such discrepancies require investigation, not an automatic assertion that PacketExplorer or tshark is wrong.

The fixed reference mapping covers frame lengths, IPv4 header fields, TCP raw sequence/ack and ports, UDP length/ports, TRDP ComID/sequence/version/message type/dataset length, OPC UA transport type/chunk/length/channel and S7 ROSCTR/PDU reference/parameter and data lengths. The reference stage does **not** compare entire reconstructed messages, arbitrary XML datasets, encrypted values, application transaction timings or reassembly state. Those use separate known-answer PCAP tests and still require real capture review.

Mapping references (official Wireshark display-filter references):
[TCP](https://www.wireshark.org/docs/dfref/t/tcp.html), [TRDP](https://www.wireshark.org/docs/dfref/t/trdp.html), [OPC UA](https://www.wireshark.org/docs/dfref/o/opcua.html), [S7comm](https://www.wireshark.org/docs/dfref/s/s7comm.html).

## Privacy and external captures

Only locally authorized, anonymized captures should be used for external sharing. The tool reports the build, capture SHA-256, frame count, field names, aggregate counts and up to 100 discrepancy locations per stage; it does not emit addresses, raw payloads, usernames, passwords, TLS keys, or the actual compared values. The hash identifies the capture, so remove it before sharing the report if necessary. No network request is made. Do not copy real captures or private reports into a public repository.

## RC94 results

The independent oracle checked 2,704 value/span pairs across 430 frames from 20 bundled synthetic PCAP/PCAPNGs. 13,661 full/truncated decodes from a selected 185-frame corpus had no out-of-frame spans or decoder exceptions. An additional 92 impossible OPC UA TCP header sizes are rejected consistently by both packet and reassembly decoders. Existing known-answer tests cover selected OPC UA service bodies/offsets and S7 COTP reconstruction, TRDP and other industrial fields. Actual tshark is absent in the local environment, so no external numerical comparison was run.

The manual `reference-validation.yml` workflow installs real tshark on a CI runner, checks six public synthetic captures, and stores the report artifacts even on a failed/incomplete comparison. It is not a public release or a real-world capture collection. See [RELEASE-ROADMAP.md](RELEASE-ROADMAP.md) for the actual release gate.
