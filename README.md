# CyberGuard – Network Defense Simulator

CS1121 Computer Science II – Final Project (University of Idaho)
Khalid Alhamami – individual project

CyberGuard simulates a small organization's network and helps a security
administrator respond to an attack. Devices (routers, firewalls, servers,
workstations) are vertices of a weighted undirected graph; each link has a
risk score. The program answers questions such as: which device is this,
which alert is most urgent, what can an attacker reach from a compromised
machine, what is the lowest-risk path between two devices, and which set of
links connects everything with the lowest total risk.

It comes in two forms that share exactly the same C++ code
(`include/cyberguard.h`):

- `main.cpp` – interactive console menu
- `src/gui_main.cpp` – Windows graphical interface (Win32); every button calls
  the same functions as the console menu

## Main features

- Load a network from a text file (original 6-device, larger 20-device and
  disconnected networks are included)
- Add, search (by ID or IP address) and remove devices
- List devices sorted by ID, rank devices by vulnerability count
- Connect and disconnect devices
- Isolate a compromised device (cuts all of its links in both directions)
- Undo the last action (add, remove, connect, disconnect, isolate)
- Reachability and hop count from a compromised device (BFS)
- Separate network segments (DFS)
- Lowest-risk path between two devices (Dijkstra), recalculated after any change
- Lowest-risk backbone (minimum spanning tree, Kruskal); a minimum spanning
  forest on disconnected networks
- Security alerts processed by severity (max heap)
- Ordinary maintenance tasks processed in arrival order (FIFO queue)
- View of both hash tables, including collisions and deleted slots

## Data structures and algorithms

| Structure / algorithm | Where it is used |
|---|---|
| Hash table with linear probing (tombstones on removal, grows at 75% load) | Device lookup by ID and by IP address |
| AVL tree | Devices kept in ID order; inorder traversal lists them sorted |
| Max-heap priority queue (array based) | Security alerts, highest severity first, ties in arrival order |
| FIFO queue (circular array, capacity 20) | Ordinary maintenance tasks |
| Stack (`vector` with push_back/pop_back) | Undo of administrative actions |
| Weighted undirected graph (adjacency lists) | The network itself |
| BFS | Reachability and hop counts from a compromised device |
| DFS | Separate network segments |
| Dijkstra | Lowest-risk path |
| Kruskal + union-find | Minimum spanning tree / forest (secure backbone) |
| Bubble sort | Ranking devices by vulnerability count |

Removed devices keep their slot in the device array as inactive entries, so
the indexes stored in adjacency lists, the hash tables and the AVL tree never
shift. Removal deletes the device from both hash tables and the AVL tree and
removes every link to it from both sides.

## Requirements

- Windows with a MinGW-w64 g++ compiler that supports C++17
  (tested with MSYS2 UCRT64 g++ 16.2.0). `tools\build.bat` uses `g++` from
  PATH, or `C:\msys64\ucrt64\bin` if it is not on PATH.
- The console program and the tests are standard C++17 and also compile with
  g++ on Linux. The graphical interface needs Windows.
- No other libraries are needed.

## Building

Double-click `tools\build.bat`, or run it from a terminal in the project
folder:

```
tools\build.bat
```

It creates `build\CyberGuard.exe`, `build\CyberGuardGUI.exe` and
`build\test_core.exe`. The equivalent commands, run from the project folder:

```
g++ -std=c++17 -Wall -O2 -static -o build\CyberGuard.exe main.cpp
g++ -std=c++17 -Wall -O2 -static -mwindows -o build\CyberGuardGUI.exe src\gui_main.cpp -lgdi32
g++ -std=c++17 -Wall -O2 -static -o build\test_core.exe tests\test_core.cpp
```

On Linux (console program and tests only):

```
g++ -std=c++17 -O2 -o CyberGuard main.cpp
g++ -std=c++17 -O2 -o test_core tests/test_core.cpp
```

## Running

Run the programs from the project folder so the `data` folder is found.

Console menu:

```
build\CyberGuard.exe
```

The original 6-device network loads automatically. Choose menu numbers; option 1
loads another network (1 = original, 2 = larger, 3 = disconnected, or a file
path). Invalid input is rejected with a message.

Scripted run (the menu reads the commands from a file and echoes them):

```
build\CyberGuard.exe --echo < tests\script_original.txt
```

Automated tests:

```
build\test_core.exe
```

`tools\run_tests.bat` runs the automated tests and the three scripted sessions
and saves their output in `tests\output\`.

## Using the Windows interface

Start `build\CyberGuardGUI.exe` (double-click works).

- **Network** buttons load the original, larger or disconnected network.
- The device list is the AVL tree's inorder traversal. Clicking a device puts
  its ID in the *Device ID* box.
- Fill in the boxes the action needs, then click a button:
  - *Device ID*: search, remove, isolate, reachability, start of a route, alert device
  - *Second ID*: other end of a connection or route
  - *Risk / Severity*: link risk (1–100) or alert severity (1–10)
  - *Name*, *IP address*, *Vulnerabilities*: for adding a device (IP also for IP search)
  - *Alert / task text*: alert message or task description
- The output box shows the real output of the C++ function that ran; the line
  at the bottom shows the current network size, alerts, tasks and undo steps.

## Network file format

```
# comment
DEVICE|id|name|ip|vulnerabilities
LINK|firstId|secondId|risk
```

## Project layout

```
include/cyberguard.h   all data structures and algorithms
main.cpp               console menu
src/gui_main.cpp       Windows interface
data/                  original6.txt, large20.txt, disconnected.txt
tests/test_core.cpp    automated tests (105 checks)
tests/script_*.txt     scripted console sessions
tests/output/          output of the tests and scripted sessions on Windows
tools/                 build.bat, run_tests.bat
docs/screenshots/      screenshots of the build, tests and interface
```

## Test results

On Windows (MSYS2 g++ 16.2.0) `build\test_core.exe` reports
`Result: 105 passed, 0 failed`. The checks cover hash collisions, removal and
re-insertion, device removal and restoration, isolation in both directions,
path recalculation, undo, the larger and disconnected networks, alert
ordering, the task queue, sorting, AVL balance and invalid input. Full output
is in `tests/output/windows_test_core.txt`.

Note: the hash function uses `unsigned long`, which is 32 bits on Windows and
64 bits on Linux, so the slot numbers shown in the hash table view can differ
between the two systems. Lookups, collision handling and all test results
are the same on both.
