# CyberGuard – Network Defense Simulator

CS1121 Computer Science II – Final Project, University of Idaho
Khalid Alhamami (individual project)

CyberGuard models an organization's network as a weighted graph (devices are
vertices, links have a risk score) and helps an administrator respond to an
attack: find devices, rank alerts, see what a compromised device can reach,
isolate it, and find low-risk routes and a low-risk backbone.

The console program (`main.cpp`) and the Windows interface (`src/gui_main.cpp`)
use the same code in `include/cyberguard.h`.

## Features

- Load a network file (original 6-device, larger 20-device, disconnected)
- Add, remove and search devices by ID or IP address
- Connect / disconnect devices; isolate a compromised device
- Undo the last add, remove, connect, disconnect or isolate
- Reachability with hop counts, network segments, lowest-risk path
- Secure backbone computed with Kruskal and with Prim, totals compared
- Security alerts by severity; ordinary tasks in arrival order
- Devices listed by ID or ranked by vulnerability count

## Data structures and algorithms

| Structure / algorithm | Used for |
|---|---|
| Hash table, linear probing | Device lookup by ID and by IP |
| AVL tree | Devices in ID order |
| Max heap | Security alerts by severity |
| Circular queue (FIFO) | Ordinary tasks |
| Stack | Undo |
| Weighted graph (adjacency lists) | The network |
| BFS | Reachability and hop counts |
| DFS | Network segments |
| Dijkstra | Lowest-risk path |
| Kruskal (union-find) and Prim | Minimum spanning tree / forest |
| Bubble sort | Ranking by vulnerability |

## Requirements

C++17 compiler. Tested on Windows with MSYS2 MinGW-w64 g++. The Windows
interface needs Windows; the console program and tests also build on Linux.

## Build

Double-click `tools\build.bat`, or from the project folder:

```
g++ -std=c++17 -O2 -static -o build\CyberGuard.exe main.cpp
g++ -std=c++17 -O2 -static -mwindows -o build\CyberGuardGUI.exe src\gui_main.cpp -lgdi32
g++ -std=c++17 -O2 -static -o build\test_core.exe tests\test_core.cpp
```

(`tools\build.bat` creates the `build` folder and uses `C:\msys64\ucrt64\bin`
if `g++` is not on PATH.)

## Run

Run from the project folder so the `data` folder is found.

- Console: `build\CyberGuard.exe` – choose options by number; option 1 loads
  another network.
- Windows interface: `build\CyberGuardGUI.exe` – load a network with the buttons
  at the top, click a device to fill *Device ID*, fill the other boxes an
  action needs (second ID, risk/severity, name, IP, vulnerabilities, text) and
  click the action button. The output box shows the result.
- Tests: `build\test_core.exe`, or `tools\run_tests.bat` to run the tests and
  the three scripted console sessions (`tests\script_*.txt`) and save their
  output in `tests\output\`.

## Network file format

```
DEVICE|id|name|ip|vulnerabilities
LINK|firstId|secondId|risk
```

## Screenshots

See `docs/screenshots/`.
