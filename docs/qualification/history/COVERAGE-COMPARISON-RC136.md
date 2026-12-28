# RC136 measured local coverage change from RC135

Same V8/AST metric and unchanged denominator; browser coverage not included.

| Scope | RC135 statement entry | RC136 statement entry | Additional statement points |
|---|---:|---:|---:|
| TOTAL | 52% | 52.7% | +253 |
| core | 75.2% | 77.4% | +242 |
| jsDissectorCore | 91% | 91% | +0 |
| luaPort | 82.7% | 82.7% | +0 |
| luaIR | 81.5% | 81.8% | +11 |
| luaWorker | 91.2% | 91.2% | +0 |
| module | 23.4% | 23.4% | +0 |
| Resource management (selected entry points) | 85.9% | 85.9% | +0 |
| Capture import/export | 56.5% | 63.6% | +50 |
| Protocol decoding (selected entry points) | 89.8% | 89.8% | +0 |
| Display filters | 73.6% | 74.3% | +3 |
| Reassembly (selected entry points) | 80% | 81% | +6 |
| PDU/SDU correlation | 87.3% | 87.3% | +0 |
| Detail and navigation (selected entry points) | 80.5% | 80.5% | +0 |

All three measured metrics have nondecreasing point counts across all listed scopes. Untested UI and independent live browser/tshark execution remain open.
