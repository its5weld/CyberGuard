# CyberGuard – Network Defense Simulator

CS1121 Computer Science II – Final Project, University of Idaho
Khalid Alhamami (individual project)

CyberGuard models an organization's network as a weighted graph (devices are
vertices, links have a risk score) and helps an administrator respond to an
attack: find devices, rank alerts, see what a compromised device can reach,
isolate it, and find low-risk routes and a low-risk backbone.

It has a console program (`main.cpp`) and a Windows interface
(`src/gui_main.cpp`). Both use the same code in `include/cyberguard.h`.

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
| Insertion sort | Ranking by vulnerability |

## Requirements

Windows with MSYS2 MinGW-w64 `g++` (C++17), either on PATH or installed in
`C:\msys64\ucrt64`.

## Build

Run `tools\build.bat`. It creates `build\CyberGuard.exe` (console),
`build\CyberGuardGUI.exe` (Windows interface) and `build\test_core.exe` (tests).

On any system with a C++17 `g++`, the console program can also be built and
run from the project folder:

```
g++ -std=c++17 -o CyberGuard main.cpp
./CyberGuard
```

## Run

Run the programs from the project folder so the `data` folder is found.

- Console: `build\CyberGuard.exe`. Choose options by number; option 1 loads
  another network.
- Windows interface: `build\CyberGuardGUI.exe`. Load a network with the top
  buttons, click a device to fill *Device ID*, fill any other boxes the action
  needs and click the action button. To remove a device by IP, leave
  *Device ID* empty and fill *IP address*.
- Tests: `tools\run_tests.bat` runs the automated tests and three scripted
  console sessions (`tests\script_*.txt`) and saves the output in
  `tests\output\`.

## Network file format

```
DEVICE|id|name|ip|vulnerabilities
LINK|firstId|secondId|risk
```

## Screenshots

See `docs/screenshots/`.
