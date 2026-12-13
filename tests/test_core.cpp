// CyberGuard automated tests. Run from the project folder so the data files are found.

#include "../include/cyberguard.h"

int passed = 0, failed = 0;

void check(bool condition, const string& description) {
    if (condition) {
        passed++;
        cout << "PASS  " << description << "\n";
    } else {
        failed++;
        cout << "FAIL  " << description << "\n";
    }
}

string dataPath(const string& name) {
    string candidates[] = {"data/" + name, "../data/" + name};
    for (const string& p : candidates) {
        ifstream f(p);
        if (f)
            return p;
    }
    return "data/" + name;
}

bool load(Network& net, const string& name) {
    stringstream quiet;
    return net.loadFromFile(dataPath(name), quiet);
}

int segmentCount(Network& net) {
    stringstream quiet;
    return net.segments(quiet);
}

int pathRisk(Network& net, int a, int b) {
    stringstream quiet;
    return net.lowestRiskPath(a, b, quiet);
}

int mstTotal(Network& net) {
    stringstream quiet;
    return net.minimumSpanningTree(quiet);
}

int primTotal(Network& net) {
    stringstream quiet;
    return net.primMST(quiet);
}

bool sortedById(Network& net) {
    vector<int> order;
    net.tree.inorder(order);
    for (int i = 1; i < (int)order.size(); i++)
        if (net.devices[order[i - 1]].id >= net.devices[order[i]].id)
            return false;
    return (int)order.size() == net.activeCount();
}

// No adjacency list may point at a removed device, and every link
// must exist in both directions.
bool graphConsistent(Network& net) {
    for (int i = 0; i < (int)net.adj.size(); i++) {
        if (!net.devices[i].active && !net.adj[i].empty())
            return false;
        for (const Edge& e : net.adj[i]) {
            if (!net.devices[e.to].active)
                return false;
            bool back = false;
            for (const Edge& r : net.adj[e.to])
                if (r.to == i && r.risk == e.risk)
                    back = true;
            if (!back)
                return false;
        }
    }
    return true;
}

void testHashTable() {
    cout << "\n== Hash table (linear probing) ==\n";
    HashTable t(11);

    // find two keys that collide (same home slot) in a table of 11
    string k1 = "", k2 = "";
    for (int a = 1; a < 500 && k2.empty(); a++)
        for (int b = a + 1; b < 500; b++)
            if (t.homeIndex(to_string(a)) == t.homeIndex(to_string(b))) {
                k1 = to_string(a);
                k2 = to_string(b);
                break;
            }
    cout << "Colliding keys: " << k1 << " and " << k2 << " (home slot "
         << t.homeIndex(k1) << ")\n";

    check(t.insert(k1, 10), "insert first colliding key");
    check(t.insert(k2, 20), "insert second colliding key");
    check(t.lastProbes >= 2, "second colliding key needed more than one probe");
    check(t.find(k1) == 10 && t.find(k2) == 20, "both colliding keys found with correct values");
    check(t.findSlot(k2) != t.homeIndex(k2), "second key stored away from its home slot");
    check(!t.insert(k1, 99), "duplicate key rejected");
    check(t.find("999") == -1, "unsuccessful search returns -1");

    check(t.remove(k1), "remove first colliding key");
    check(t.find(k1) == -1, "removed key no longer found");
    check(t.find(k2) == 20, "key after the removed one still found (tombstone keeps probe chain)");
    check(!t.remove(k1), "removing a missing key fails");
    check(t.insert(k1, 30) && t.find(k1) == 30, "re-insert after removal works");

    HashTable g(11);
    bool all = true;
    for (int i = 1; i <= 40; i++)
        all = all && g.insert("10.0.0." + to_string(i), i);
    for (int i = 1; i <= 40; i++)
        all = all && g.find("10.0.0." + to_string(i)) == i;
    check(all && g.capacity() > 40, "table grows (rehash) and keeps all 40 entries");
}

void testOriginalNetwork() {
    cout << "\n== Original six-device network ==\n";
    Network net;
    check(load(net, "original6.txt"), "load original6.txt");
    check(net.activeCount() == 6 && net.linkCount() == 6, "6 devices and 6 links");
    check(net.indexOfId(4) != -1 && net.devices[net.indexOfId(4)].name == "Database",
          "hash search by ID 4 finds Database");
    check(net.indexOfIp("192.168.1.5") != -1 &&
          net.devices[net.indexOfIp("192.168.1.5")].id == 5,
          "hash search by IP 192.168.1.5 finds device 5");
    check(net.indexOfId(42) == -1, "search for missing ID 42 fails");
    check(net.indexOfIp("8.8.8.8") == -1, "search for missing IP fails");
    check(pathRisk(net, 1, 6) == 11, "Dijkstra 1 -> 6 total risk is 11");
    check(segmentCount(net) == 1, "DFS finds 1 segment");
    check(mstTotal(net) == 16, "MST total risk is 16");
    check(primTotal(net) == 16, "Prim MST total risk is also 16");
    check(sortedById(net), "AVL inorder lists devices sorted by ID");
}

void testIsolationAndUndo() {
    cout << "\n== Isolation, recalculation and undo ==\n";
    Network net;
    load(net, "original6.txt");
    stringstream quiet;

    check(net.isolate(3, quiet), "isolate Web Server (3)");
    check(primTotal(net) == mstTotal(net), "Prim and Kruskal agree after isolation (forest)");
    check(!net.hasLink(2, 3) && !net.hasLink(3, 4) && !net.hasLink(3, 5),
          "all three links of device 3 removed");
    bool noBackRefs = true;
    for (int i = 0; i < (int)net.adj.size(); i++)
        for (const Edge& e : net.adj[i])
            if (e.to == net.indexOfId(3))
                noBackRefs = false;
    check(noBackRefs, "no neighbour still points to device 3 (both directions cut)");
    check(pathRisk(net, 1, 6) == -1, "after isolation there is no path 1 -> 6");
    check(segmentCount(net) == 3, "after isolation DFS finds 3 segments");
    check(graphConsistent(net), "graph consistent after isolation");
    check(!net.isolate(3, quiet), "isolating an already isolated device is refused");

    check(net.undo(quiet), "undo isolation");
    check(net.hasLink(2, 3) && net.hasLink(3, 4) && net.hasLink(3, 5),
          "undo restored all three links");
    check(pathRisk(net, 1, 6) == 11, "path 1 -> 6 back to risk 11 after undo");
    check(segmentCount(net) == 1, "back to 1 segment after undo");

    check(net.disconnect(4, 6, quiet), "disconnect 4-6");
    check(pathRisk(net, 1, 6) == -1, "no path to 6 after disconnect");
    check(net.undo(quiet) && net.hasLink(4, 6), "undo disconnect restores 4-6");
    check(net.connect(1, 6, 1, quiet), "connect 1-6 with risk 1");
    check(pathRisk(net, 1, 6) == 1, "new direct link gives path risk 1");
    check(net.undo(quiet) && !net.hasLink(1, 6), "undo connect removes 1-6");
    check(!net.undo(quiet), "undo with empty stack is refused");
}

void testRemoval() {
    cout << "\n== Device removal ==\n";
    Network net;
    load(net, "original6.txt");
    stringstream quiet;

    check(net.removeDevice(2, quiet), "remove Firewall (2)");
    check(net.indexOfId(2) == -1, "ID 2 no longer in hash table");
    check(net.indexOfIp("192.168.1.2") == -1, "IP 192.168.1.2 no longer in hash table");
    check(net.activeCount() == 5 && net.linkCount() == 3, "5 devices and 3 links left");
    bool othersFound = true;
    int ids[] = {1, 3, 4, 5, 6};
    for (int id : ids)
        othersFound = othersFound && net.indexOfId(id) != -1 &&
                      net.devices[net.indexOfId(id)].id == id;
    check(othersFound, "every other device still found by hash ID");
    check(sortedById(net), "AVL no longer lists device 2");
    check(net.tree.isBalanced(), "AVL still balanced");
    check(graphConsistent(net), "no link points to the removed device");
    check(segmentCount(net) == 2, "router is now cut off: 2 segments");
    check(pathRisk(net, 1, 6) == -1, "no path 1 -> 6 without the firewall");
    check(pathRisk(net, 5, 6) == 12, "path 5 -> 6 recalculated: 5-3-4-6 risk 12");
    check(!net.removeDevice(2, quiet), "removing it again fails");
    check(!net.connect(1, 2, 3, quiet), "cannot link to a removed device");

    check(net.addDevice(7, "IDS Sensor", "192.168.1.7", 0, quiet), "add new device 7 after removal");
    check(net.addDevice(8, "Spare", "192.168.1.2", 0, quiet), "removed IP can be reused");
    check(net.undo(quiet) && net.indexOfId(8) == -1, "undo add of device 8");
    check(net.undo(quiet) && net.indexOfId(7) == -1, "undo add of device 7");
    check(net.undo(quiet), "undo removal of device 2");
    check(net.indexOfId(2) != -1 && net.indexOfIp("192.168.1.2") != -1,
          "device 2 back in both hash tables");
    check(net.hasLink(1, 2) && net.hasLink(2, 3) && net.hasLink(2, 5),
          "all three links of device 2 restored");
    check(pathRisk(net, 1, 6) == 11 && segmentCount(net) == 1, "path and segments back to normal");
    check(sortedById(net) && graphConsistent(net), "AVL and graph consistent after undo");

    check(net.removeDeviceByIp("192.168.1.4", quiet) && net.indexOfId(4) == -1 &&
          net.indexOfIp("192.168.1.4") == -1, "remove Database by IP 192.168.1.4");
    check(!net.removeDeviceByIp("10.9.9.9", quiet), "removing a missing IP fails");
    check(net.undo(quiet) && net.hasLink(3, 4) && net.hasLink(4, 6) && graphConsistent(net),
          "undo restores the device removed by IP and its links");
}

void testDisconnected() {
    cout << "\n== Disconnected network ==\n";
    Network net;
    check(load(net, "disconnected.txt"), "load disconnected.txt");
    check(net.activeCount() == 11, "11 devices");
    check(segmentCount(net) == 4, "DFS finds 4 segments (3 groups + standalone kiosk)");
    check(pathRisk(net, 201, 206) == -1, "Dijkstra reports no path between segments");
    check(pathRisk(net, 205, 208) == 5, "Dijkstra inside a segment: 205 -> 208 risk 5");
    check(mstTotal(net) == 16, "minimum spanning forest total risk is 16");
    check(primTotal(net) == 16, "Prim forest total risk is also 16");
    stringstream out;
    net.reachability(206, out);
    check(out.str().find("Reachable: 4 of 11") != string::npos, "BFS from 206 reaches 4 of 11");
    stringstream kiosk;
    net.reachability(211, kiosk);
    check(kiosk.str().find("Reachable: 1 of 11") != string::npos, "BFS from standalone kiosk reaches only itself");
}

void testLargeNetwork() {
    cout << "\n== Larger 20-device network ==\n";
    Network net;
    check(load(net, "large20.txt"), "load large20.txt");
    check(net.activeCount() == 20 && net.linkCount() == 28, "20 devices and 28 links");
    check(segmentCount(net) == 1, "one connected segment");
    stringstream mst;
    net.minimumSpanningTree(mst);
    check(mst.str().find("Links kept: 19 of 28") != string::npos, "MST keeps 19 links for 20 devices");
    stringstream prim;
    int primRisk = net.primMST(prim);
    check(prim.str().find("Links kept: 19.") != string::npos && primRisk == mstTotal(net),
          "Prim keeps 19 links with the same total as Kruskal");
    int before = pathRisk(net, 101, 109);
    check(before == 10, "path 101 -> 109 risk 10 (through the core switch)");
    stringstream quiet;
    net.isolate(102, quiet);
    check(!net.hasLink(102, 115) && graphConsistent(net), "isolating core switch cuts its links");
    check(pathRisk(net, 101, 109) == 15, "path 101 -> 109 recalculated around the switch: risk 15");
    check(pathRisk(net, 115, 110) == -1, "HR workstation 115 has no path once the switch is isolated");
    net.undo(quiet);
    check(pathRisk(net, 101, 109) == before, "undo restores the original path cost");
    net.removeDevice(102, quiet);
    check(graphConsistent(net) && sortedById(net), "removing core switch keeps structures consistent");
    check(segmentCount(net) > 1, "network splits after removing core switch");
}

void testAlertsTasksSorting() {
    cout << "\n== Alerts, tasks, sorting, AVL ==\n";
    Network net;
    load(net, "original6.txt");
    stringstream quiet;
    net.addAlert(3, 1, "Suspicious login attempt", quiet);
    net.addAlert(9, 5, "Workstation compromised", quiet);
    net.addAlert(5, 3, "Unexpected network traffic", quiet);
    net.addAlert(9, 4, "Database exfiltration", quiet);
    vector<Alert> order = net.alerts.inPriorityOrder();
    check(order.size() == 4 && order[0].severity == 9 && order[0].deviceId == 5 &&
          order[1].severity == 9 && order[1].deviceId == 4 &&
          order[2].severity == 5 && order[3].severity == 3,
          "max heap order: 9, 9 (arrival order), 5, 3");
    check(!net.addAlert(11, 1, "x", quiet), "severity 11 rejected");
    check(!net.addAlert(5, 99, "x", quiet), "alert for missing device rejected");

    net.addTask("Patch web server", quiet);
    net.addTask("Rotate passwords", quiet);
    string t;
    net.tasks.dequeue(t);
    check(t == "Patch web server", "task queue is first in, first out");
    for (int i = 0; i < 25; i++)
        net.addTask("task " + to_string(i), quiet);
    check(net.tasks.full() && net.tasks.size() == TaskQueue::CAPACITY, "task queue stops at capacity 20");

    stringstream rank;
    net.rankByVulnerability(rank);
    string r = rank.str();
    check(r.find("1. Workstation") != string::npos && r.find("6. Firewall") != string::npos,
          "insertion sort ranks Workstation first and Firewall last");

    AVLTree tree;
    for (int i = 1; i <= 100; i++)
        tree.insert(i, i);
    check(tree.isBalanced() && tree.height() <= 8, "AVL stays balanced with 100 sorted inserts");
    for (int i = 1; i <= 100; i += 2)
        tree.remove(i);
    vector<int> order2;
    tree.inorder(order2);
    check(tree.isBalanced() && order2.size() == 50 && order2[0] == 2, "AVL balanced after 50 removals");
}

void testInvalidInput() {
    cout << "\n== Invalid input ==\n";
    Network net;
    load(net, "original6.txt");
    stringstream quiet;
    int v;
    check(!Network::toInt("abc", v), "'abc' is not a number");
    check(!Network::toInt("12x", v), "'12x' is not a number");
    check(!Network::toInt("", v), "empty text is not a number");
    check(Network::toInt(" 42 ", v) && v == 42, "' 42 ' is read as 42");
    check(!net.addDevice(-5, "Bad", "1.1.1.1", 0, quiet), "negative ID rejected");
    check(!net.addDevice(1, "Dup", "1.1.1.1", 0, quiet), "duplicate ID rejected");
    check(!net.addDevice(9, "Dup IP", "192.168.1.1", 0, quiet), "duplicate IP rejected");
    check(!net.addDevice(9, "Neg", "1.1.1.9", -1, quiet), "negative vulnerability count rejected");
    check(!net.connect(1, 1, 3, quiet), "self link rejected");
    check(!net.connect(1, 3, 0, quiet), "risk 0 rejected");
    check(!net.connect(1, 2, 3, quiet), "duplicate link rejected");
    check(!net.connect(1, 77, 3, quiet), "link to missing device rejected");
    check(!net.disconnect(1, 6, quiet), "disconnecting unlinked devices rejected");
    stringstream missing;
    check(!net.loadFromFile("data/no_such_file.txt", missing), "missing network file reported");
    check(graphConsistent(net) && net.activeCount() == 6, "network unchanged after invalid operations");
}

int main() {
    cout << "CyberGuard automated tests\n";
    testHashTable();
    testOriginalNetwork();
    testIsolationAndUndo();
    testRemoval();
    testDisconnected();
    testLargeNetwork();
    testAlertsTasksSorting();
    testInvalidInput();
    cout << "\nResult: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
