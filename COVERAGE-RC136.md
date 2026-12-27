# 0.13.0-rc.136 measured JavaScript coverage

local Node regression execution; browser coverage not included. source AST statement starts, function body entries, explicit branch-arm starts; unmapped points counted uncovered.

| Scope | Statement entry | Function entry | Explicit branch arms |
|---|---:|---:|---:|
| TOTAL | 52.7% (17779/33715) | 48.2% (2187/4535) | 50.3% (10084/20036) |
| core | 77.4% (8633/11153) | 80.5% (875/1087) | 66.8% (4622/6922) |
| jsDissectorCore | 91% (607/667) | 96.2% (100/104) | 78.2% (341/436) |
| luaPort | 82.7% (1567/1894) | 89.8% (238/265) | 71.6% (1120/1565) |
| luaIR | 81.8% (3014/3684) | 92.3% (371/402) | 72.2% (1821/2522) |
| luaWorker | 91.2% (196/215) | 97% (32/33) | 81.4% (144/177) |
| module | 23.4% (3762/16102) | 21.6% (571/2644) | 24.2% (2036/8414) |
| Resource management (selected entry points) | 85.9% (85/99) | 70.8% (17/24) | 57.1% (28/49) |
| Capture import/export | 63.6% (447/703) | 50% (24/48) | 59.7% (221/370) |
| Protocol decoding (selected entry points) | 89.8% (1270/1415) | 94.3% (33/35) | 80.3% (680/847) |
| Display filters | 74.3% (352/474) | 78.9% (30/38) | 59.4% (203/342) |
| Reassembly (selected entry points) | 81% (479/591) | 86.7% (39/45) | 75.9% (287/378) |
| PDU/SDU correlation | 87.3% (310/355) | 80.4% (41/51) | 75% (213/284) |
| Detail and navigation (selected entry points) | 80.5% (383/476) | 85.2% (46/54) | 72.5% (251/346) |

Full per-function gap inventory in coverage.json. Areas are selected named functions, not comprehensive partitions.
