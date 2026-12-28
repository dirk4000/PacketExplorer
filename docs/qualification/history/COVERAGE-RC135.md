# RC135 measured JavaScript coverage

local Node regression execution; browser coverage not included. source AST statement starts, function body entries, explicit branch-arm starts; unmapped points counted uncovered.

| Scope | Statement entry | Function entry | Explicit branch arms |
|---|---:|---:|---:|
| TOTAL | 52% (17526/33715) | 47.9% (2174/4535) | 49.8% (9983/20036) |
| core | 75.2% (8391/11153) | 79.3% (862/1087) | 65.4% (4528/6922) |
| jsDissectorCore | 91% (607/667) | 96.2% (100/104) | 78.2% (341/436) |
| luaPort | 82.7% (1567/1894) | 89.8% (238/265) | 71.6% (1120/1565) |
| luaIR | 81.5% (3003/3684) | 92.3% (371/402) | 71.9% (1814/2522) |
| luaWorker | 91.2% (196/215) | 97% (32/33) | 81.4% (144/177) |
| module | 23.4% (3762/16102) | 21.6% (571/2644) | 24.2% (2036/8414) |
| Resource management (selected entry points) | 85.9% (85/99) | 70.8% (17/24) | 57.1% (28/49) |
| Capture import/export | 56.5% (397/703) | 45.8% (22/48) | 52.4% (194/370) |
| Protocol decoding (selected entry points) | 89.8% (1270/1415) | 94.3% (33/35) | 80.3% (680/847) |
| Display filters | 73.6% (349/474) | 78.9% (30/38) | 58.5% (200/342) |
| Reassembly (selected entry points) | 80% (473/591) | 86.7% (39/45) | 75.7% (286/378) |
| PDU/SDU correlation | 87.3% (310/355) | 80.4% (41/51) | 75% (213/284) |
| Detail and navigation (selected entry points) | 80.5% (383/476) | 85.2% (46/54) | 72.5% (251/346) |

Full per-function gap inventory in COVERAGE-RC135.json. Areas are selected named functions, not comprehensive partitions.
