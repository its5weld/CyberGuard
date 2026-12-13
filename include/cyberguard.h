// CyberGuard - Network Defense Simulator
// CS1121 Computer Science II - Final Project
// Khalid Alhamami
//
// Core data structures and algorithms. This one header is shared by the
// console program (main.cpp), the Windows interface (src/gui_main.cpp)
// and the automated tests (tests/test_core.cpp).
//
// Every report function writes to an ostream, so the console can print to
// cout and the Windows interface can show the same text in its window.

#ifndef CYBERGUARD_H
#define CYBERGUARD_H

#include <algorithm>
#include <climits>
#include <fstream>
#include <iostream>
#include <queue>
#include <sstream>
#include <string>
#include <vector>
using namespace std;

// ------------------------------------------------------------------
// Basic records
// ------------------------------------------------------------------

struct Device {
    int id;
    string name;
    string ip;
    int vulnerabilities;
    bool active;          // false after the device is removed
};

struct Edge {
    int to;               // index of the neighbour in the devices vector
    int risk;             // weight of the link
};

// ------------------------------------------------------------------
// 1. Hash table with linear probing
//    Maps a text key (a device ID or an IP address) to the device's
//    index. Removed entries are marked DELETED (tombstones) so later
//    searches keep probing past them.
// ------------------------------------------------------------------

class HashTable {
public:
    enum State { EMPTY, OCCUPIED, DELETED };

    struct Slot {
        string key;
        int value;
        State state;
    };

    int lastProbes;       // slots checked by the last insert/find/remove

    HashTable(int capacity = 11) {
        table.assign(capacity, {"", -1, EMPTY});
        count = 0;
        deletedCount = 0;
        lastProbes = 0;
    }

    int capacity() const { return (int)table.size(); }

    int homeIndex(const string& key) const {
        unsigned int h = 0;
        for (char c : key)
            h = h * 31 + (unsigned char)c;
        return (int)(h % table.size());
    }

    // Returns false if the key is already stored.
    bool insert(const string& key, int value) {
        // keep the table at most 75% full (counting tombstones)
        if ((count + deletedCount + 1) * 4 > capacity() * 3)
            rehash(capacity() * 2 + 1);

        int home = homeIndex(key);
        int firstDeleted = -1;
        lastProbes = 0;

        for (int step = 0; step < capacity(); step++) {
            int i = (home + step) % capacity();
            lastProbes++;

            if (table[i].state == EMPTY) {
                int target = (firstDeleted != -1) ? firstDeleted : i;
                if (firstDeleted != -1)
                    deletedCount--;
                table[target] = {key, value, OCCUPIED};
                count++;
                return true;
            }
            if (table[i].state == OCCUPIED && table[i].key == key)
                return false;
            if (table[i].state == DELETED && firstDeleted == -1)
                firstDeleted = i;
        }
        return false;   // not reached: the 75% limit always leaves an empty slot
    }

    // Returns the slot holding the key, or -1.
    int findSlot(const string& key) {
        int home = homeIndex(key);
        lastProbes = 0;

        for (int step = 0; step < capacity(); step++) {
            int i = (home + step) % capacity();
            lastProbes++;

            if (table[i].state == EMPTY)
                return -1;
            if (table[i].state == OCCUPIED && table[i].key == key)
                return i;
        }
        return -1;
    }

    // Returns the stored value (device index), or -1.
    int find(const string& key) {
        int slot = findSlot(key);
        return (slot == -1) ? -1 : table[slot].value;
    }

    bool remove(const string& key) {
        int slot = findSlot(key);
        if (slot == -1)
            return false;
        table[slot].state = DELETED;
        table[slot].key = "";
        table[slot].value = -1;
        count--;
        deletedCount++;
        return true;
    }

    void clear(int newCapacity = 11) {
        table.assign(newCapacity, {"", -1, EMPTY});
        count = 0;
        deletedCount = 0;
    }

    void print(ostream& out, const string& title) const {
        out << title << " (capacity " << capacity()
            << ", entries " << count << ", tombstones " << deletedCount << ")\n";
        for (int i = 0; i < capacity(); i++) {
            out << "  [" << i << "] ";
            if (table[i].state == EMPTY)
                out << "-";
            else if (table[i].state == DELETED)
                out << "(deleted)";
            else {
                out << table[i].key << " -> device #" << table[i].value;
                int home = homeIndex(table[i].key);
                if (home != i)
                    out << "   (home slot " << home << ", moved by collision)";
            }
            out << "\n";
        }
    }

private:
    vector<Slot> table;
    int count;
    int deletedCount;

    void rehash(int newCapacity) {
        vector<Slot> old = table;
        table.assign(newCapacity, {"", -1, EMPTY});
        count = 0;
        deletedCount = 0;
        for (const Slot& s : old)
            if (s.state == OCCUPIED)
                insert(s.key, s.value);
    }
};

// ------------------------------------------------------------------
// 2. AVL tree
//    Keeps devices ordered by ID. Inorder traversal gives the
//    device list sorted by ID.
// ------------------------------------------------------------------

struct AVLNode {
    int key;              // device ID
    int index;            // device index
    int height;
    AVLNode* left;
    AVLNode* right;
};

class AVLTree {
public:
    AVLTree() { root = nullptr; }
    ~AVLTree() { clear(); }

    void clear() {
        destroy(root);
        root = nullptr;
    }

    void insert(int key, int index) { root = insert(root, key, index); }
    void remove(int key) { root = remove(root, key); }
    int height() const { return h(root); }

    // Fills `order` with device indexes sorted by ID.
    void inorder(vector<int>& order) const { inorder(root, order); }

    bool isBalanced() const { return checkBalanced(root); }

private:
    AVLNode* root;

    static int h(AVLNode* n) { return n ? n->height : 0; }
    static void update(AVLNode* n) { n->height = 1 + max(h(n->left), h(n->right)); }
    static int balance(AVLNode* n) { return h(n->left) - h(n->right); }

    static AVLNode* rotateRight(AVLNode* y) {
        AVLNode* x = y->left;
        y->left = x->right;
        x->right = y;
        update(y);
        update(x);
        return x;
    }

    static AVLNode* rotateLeft(AVLNode* x) {
        AVLNode* y = x->right;
        x->right = y->left;
        y->left = x;
        update(x);
        update(y);
        return y;
    }

    static AVLNode* rebalance(AVLNode* n) {
        update(n);
        int b = balance(n);
        if (b > 1) {
            if (balance(n->left) < 0)
                n->left = rotateLeft(n->left);        // LR case
            return rotateRight(n);                    // LL case
        }
        if (b < -1) {
            if (balance(n->right) > 0)
                n->right = rotateRight(n->right);     // RL case
            return rotateLeft(n);                     // RR case
        }
        return n;
    }

    static AVLNode* insert(AVLNode* n, int key, int index) {
        if (n == nullptr)
            return new AVLNode{key, index, 1, nullptr, nullptr};
        if (key < n->key)
            n->left = insert(n->left, key, index);
        else if (key > n->key)
            n->right = insert(n->right, key, index);
        else {
            n->index = index;
            return n;
        }
        return rebalance(n);
    }

    static AVLNode* remove(AVLNode* n, int key) {
        if (n == nullptr)
            return nullptr;
        if (key < n->key)
            n->left = remove(n->left, key);
        else if (key > n->key)
            n->right = remove(n->right, key);
        else {
            if (n->left == nullptr || n->right == nullptr) {
                AVLNode* child = n->left ? n->left : n->right;
                delete n;
                return child;
            }
            AVLNode* successor = n->right;            // smallest in right subtree
            while (successor->left)
                successor = successor->left;
            n->key = successor->key;
            n->index = successor->index;
            n->right = remove(n->right, successor->key);
        }
        return rebalance(n);
    }

    static void inorder(AVLNode* n, vector<int>& order) {
        if (!n)
            return;
        inorder(n->left, order);
        order.push_back(n->index);
        inorder(n->right, order);
    }

    static bool checkBalanced(AVLNode* n) {
        if (!n)
            return true;
        int b = balance(n);
        return b >= -1 && b <= 1 && checkBalanced(n->left) && checkBalanced(n->right);
    }

    static void destroy(AVLNode* n) {
        if (!n)
            return;
        destroy(n->left);
        destroy(n->right);
        delete n;
    }
};

// ------------------------------------------------------------------
// 3. Max-heap priority queue for security alerts
//    Highest severity first; equal severities in arrival order.
// ------------------------------------------------------------------

struct Alert {
    int severity;         // 1 (low) to 10 (critical)
    int order;            // arrival number, breaks ties
    int deviceId;
    string message;
};

class AlertHeap {
public:
    bool empty() const { return heap.empty(); }
    int size() const { return (int)heap.size(); }
    void clear() { heap.clear(); }

    void push(const Alert& a) {
        heap.push_back(a);
        int i = (int)heap.size() - 1;
        while (i > 0) {                               // sift up
            int parent = (i - 1) / 2;
            if (!higher(heap[i], heap[parent]))
                break;
            swap(heap[i], heap[parent]);
            i = parent;
        }
    }

    Alert pop() {
        Alert top = heap[0];
        heap[0] = heap.back();
        heap.pop_back();
        int i = 0;
        int n = (int)heap.size();
        while (true) {                                // sift down
            int left = 2 * i + 1, right = 2 * i + 2, best = i;
            if (left < n && higher(heap[left], heap[best]))
                best = left;
            if (right < n && higher(heap[right], heap[best]))
                best = right;
            if (best == i)
                break;
            swap(heap[i], heap[best]);
            i = best;
        }
        return top;
    }

    // Copy of the alerts in the order they would be processed.
    vector<Alert> inPriorityOrder() const {
        AlertHeap copy = *this;
        vector<Alert> result;
        while (!copy.empty())
            result.push_back(copy.pop());
        return result;
    }

private:
    vector<Alert> heap;

    static bool higher(const Alert& a, const Alert& b) {
        if (a.severity != b.severity)
            return a.severity > b.severity;
        return a.order < b.order;
    }
};

// ------------------------------------------------------------------
// 4. FIFO queue (circular array) for ordinary maintenance tasks
// ------------------------------------------------------------------

class TaskQueue {
public:
    static const int CAPACITY = 20;

    TaskQueue() { clear(); }

    void clear() {
        front = 0;
        count = 0;
    }

    bool empty() const { return count == 0; }
    bool full() const { return count == CAPACITY; }
    int size() const { return count; }

    bool enqueue(const string& task) {
        if (full())
            return false;
        data[(front + count) % CAPACITY] = task;
        count++;
        return true;
    }

    bool dequeue(string& task) {
        if (empty())
            return false;
        task = data[front];
        front = (front + 1) % CAPACITY;
        count--;
        return true;
    }

    string at(int i) const { return data[(front + i) % CAPACITY]; }

private:
    string data[CAPACITY];
    int front;
    int count;
};

// ------------------------------------------------------------------
// 5. Undo stack records
// ------------------------------------------------------------------

enum ActionType { ADD_DEVICE, REMOVE_DEVICE, CONNECT, DISCONNECT, ISOLATE };

struct SavedLink {
    int firstId;
    int secondId;
    int risk;
};

struct Action {
    ActionType type;
    Device device;                // device involved
    vector<SavedLink> links;      // links to restore or remove
};

// ------------------------------------------------------------------
// The network: weighted undirected graph (adjacency lists) plus all
// of the structures above.
// ------------------------------------------------------------------

class Network {
public:
    vector<Device> devices;       // index = position; removed devices stay as inactive slots
    vector<vector<Edge>> adj;     // adjacency lists, same indexes as devices
    HashTable idTable;            // device ID -> index
    HashTable ipTable;            // IP address -> index
    AVLTree tree;                 // devices ordered by ID
    AlertHeap alerts;
    TaskQueue tasks;
    vector<Action> undoStack;     // used as a stack (push_back / pop_back)
    int alertCounter = 0;
    string networkName = "(none)";

    // ---------------- setup ----------------

    void clear() {
        devices.clear();
        adj.clear();
        idTable.clear();
        ipTable.clear();
        tree.clear();
        alerts.clear();
        tasks.clear();
        undoStack.clear();
        alertCounter = 0;
    }

    int activeCount() const {
        int n = 0;
        for (const Device& d : devices)
            if (d.active)
                n++;
        return n;
    }

    int linkCount() const {
        int total = 0;
        for (int i = 0; i < (int)adj.size(); i++)
            total += (int)adj[i].size();
        return total / 2;
    }

    // Hash-based lookups
    int indexOfId(int id) { return idTable.find(to_string(id)); }
    int indexOfIp(const string& ip) { return ipTable.find(ip); }

    // File format, one record per line ('#' lines are comments):
    //   DEVICE|id|name|ip|vulnerabilities
    //   LINK|firstId|secondId|risk
    bool loadFromFile(const string& path, ostream& out) {
        ifstream in(path);
        if (!in) {
            out << "Could not open network file: " << path << "\n";
            return false;
        }
        clear();
        size_t slash = path.find_last_of("/\\");
        networkName = (slash == string::npos) ? path : path.substr(slash + 1);
        string line;
        int lineNumber = 0, bad = 0;
        stringstream ignored;
        while (getline(in, line)) {
            lineNumber++;
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty() || line[0] == '#')
                continue;
            vector<string> f = split(line, '|');
            bool ok = false;
            if (f[0] == "DEVICE" && f.size() == 5) {
                int id, v;
                if (toInt(f[1], id) && toInt(f[4], v))
                    ok = addDevice(id, f[2], f[3], v, ignored, false);
            } else if (f[0] == "LINK" && f.size() == 4) {
                int a, b, r;
                if (toInt(f[1], a) && toInt(f[2], b) && toInt(f[3], r))
                    ok = connect(a, b, r, ignored, false);
            }
            if (!ok) {
                bad++;
                out << "  Skipped line " << lineNumber << ": " << line << "\n";
            }
        }
        out << "Loaded " << activeCount() << " devices and " << linkCount()
            << " links from " << networkName << "\n";
        if (bad > 0)
            out << bad << " line(s) were skipped.\n";
        return true;
    }

    // ---------------- devices ----------------

    bool addDevice(int id, const string& name, const string& ip, int vulnerabilities,
                   ostream& out, bool record = true) {
        if (id <= 0) {
            out << "Invalid ID: must be a positive number.\n";
            return false;
        }
        if (name.empty() || ip.empty()) {
            out << "Name and IP address cannot be empty.\n";
            return false;
        }
        if (vulnerabilities < 0) {
            out << "Vulnerability count cannot be negative.\n";
            return false;
        }
        if (indexOfId(id) != -1) {
            out << "A device with ID " << id << " already exists.\n";
            return false;
        }
        if (indexOfIp(ip) != -1) {
            out << "The IP address " << ip << " is already in use.\n";
            return false;
        }

        int index = (int)devices.size();
        devices.push_back({id, name, ip, vulnerabilities, true});
        adj.push_back(vector<Edge>());
        idTable.insert(to_string(id), index);
        int idProbes = idTable.lastProbes;
        ipTable.insert(ip, index);
        tree.insert(id, index);

        if (record)
            undoStack.push_back({ADD_DEVICE, devices[index], {}});

        out << "Added device " << id << " (" << name << ", " << ip << ")."
            << " ID hash: home slot " << idTable.homeIndex(to_string(id))
            << ", stored after " << idProbes << " probe(s).\n";
        return true;
    }

    bool removeDevice(int id, ostream& out, bool record = true) {
        int index = indexOfId(id);
        if (index == -1) {
            out << "Device " << id << " not found.\n";
            return false;
        }
        Device removed = devices[index];
        vector<SavedLink> links = cutAllLinks(index);

        devices[index].active = false;
        idTable.remove(to_string(id));
        ipTable.remove(removed.ip);
        tree.remove(id);

        if (record)
            undoStack.push_back({REMOVE_DEVICE, removed, links});

        out << "Removed device " << id << " (" << removed.name << ") and "
            << links.size() << " link(s).\n";
        return true;
    }

    bool removeDeviceByIp(const string& ip, ostream& out) {
        int index = indexOfIp(ip);
        if (index == -1) {
            out << "No device with IP " << ip << ".\n";
            return false;
        }
        return removeDevice(devices[index].id, out);
    }

    void searchById(int id, ostream& out) {
        int index = indexOfId(id);
        int probes = idTable.lastProbes;
        if (index == -1) {
            out << "Search ID " << id << ": not found (" << probes << " probe(s)).\n";
            return;
        }
        out << "Search ID " << id << ": found after " << probes << " probe(s).\n";
        printDevice(index, out);
    }

    void searchByIp(const string& ip, ostream& out) {
        int index = indexOfIp(ip);
        int probes = ipTable.lastProbes;
        if (index == -1) {
            out << "Search IP " << ip << ": not found (" << probes << " probe(s)).\n";
            return;
        }
        out << "Search IP " << ip << ": found after " << probes << " probe(s).\n";
        printDevice(index, out);
    }

    // ---------------- links ----------------

    bool connect(int firstId, int secondId, int risk, ostream& out, bool record = true) {
        int a = indexOfId(firstId);
        int b = indexOfId(secondId);
        if (a == -1 || b == -1) {
            out << "Both devices must exist.\n";
            return false;
        }
        if (a == b) {
            out << "A device cannot be linked to itself.\n";
            return false;
        }
        if (risk < 1 || risk > 100) {
            out << "Risk must be between 1 and 100.\n";
            return false;
        }
        if (findEdge(a, b) != -1) {
            out << "Devices " << firstId << " and " << secondId << " are already linked.\n";
            return false;
        }
        adj[a].push_back({b, risk});
        adj[b].push_back({a, risk});
        if (record)
            undoStack.push_back({CONNECT, devices[a], {{firstId, secondId, risk}}});
        out << "Linked " << firstId << " <-> " << secondId << " (risk " << risk << ").\n";
        return true;
    }

    bool disconnect(int firstId, int secondId, ostream& out, bool record = true) {
        int a = indexOfId(firstId);
        int b = indexOfId(secondId);
        if (a == -1 || b == -1) {
            out << "Both devices must exist.\n";
            return false;
        }
        int pos = findEdge(a, b);
        if (pos == -1) {
            out << "Devices " << firstId << " and " << secondId << " are not linked.\n";
            return false;
        }
        int risk = adj[a][pos].risk;
        eraseEdge(a, b);
        eraseEdge(b, a);
        if (record)
            undoStack.push_back({DISCONNECT, devices[a], {{firstId, secondId, risk}}});
        out << "Disconnected " << firstId << " <-> " << secondId << ".\n";
        return true;
    }

    // Cuts every link of a compromised device (both directions).
    bool isolate(int id, ostream& out, bool record = true) {
        int index = indexOfId(id);
        if (index == -1) {
            out << "Device " << id << " not found.\n";
            return false;
        }
        if (adj[index].empty()) {
            out << "Device " << id << " is already isolated (no links).\n";
            return false;
        }
        vector<SavedLink> links = cutAllLinks(index);
        if (record)
            undoStack.push_back({ISOLATE, devices[index], links});
        out << "Isolated device " << id << " (" << devices[index].name << "): cut "
            << links.size() << " link(s):";
        for (const SavedLink& l : links)
            out << " " << l.firstId << "-" << l.secondId;
        out << "\n";
        return true;
    }

    // ---------------- undo ----------------

    bool undo(ostream& out) {
        if (undoStack.empty()) {
            out << "Nothing to undo.\n";
            return false;
        }
        Action a = undoStack.back();
        undoStack.pop_back();
        stringstream quiet;

        switch (a.type) {
        case ADD_DEVICE:
            removeDevice(a.device.id, quiet, false);
            out << "Undo: removed the added device " << a.device.id << ".\n";
            break;
        case REMOVE_DEVICE:
            restoreDevice(a.device);
            for (const SavedLink& l : a.links)
                connect(l.firstId, l.secondId, l.risk, quiet, false);
            out << "Undo: restored device " << a.device.id << " (" << a.device.name
                << ") and " << a.links.size() << " link(s).\n";
            break;
        case CONNECT:
            disconnect(a.links[0].firstId, a.links[0].secondId, quiet, false);
            out << "Undo: removed link " << a.links[0].firstId << "-" << a.links[0].secondId << ".\n";
            break;
        case DISCONNECT:
            connect(a.links[0].firstId, a.links[0].secondId, a.links[0].risk, quiet, false);
            out << "Undo: restored link " << a.links[0].firstId << "-" << a.links[0].secondId << ".\n";
            break;
        case ISOLATE:
            for (const SavedLink& l : a.links)
                connect(l.firstId, l.secondId, l.risk, quiet, false);
            out << "Undo: reconnected device " << a.device.id << " (" << a.links.size()
                << " link(s) restored).\n";
            break;
        }
        return true;
    }

    // ---------------- listings ----------------

    void listById(ostream& out) const {
        vector<int> order;
        tree.inorder(order);
        out << "--- Devices by ID (AVL inorder, tree height " << tree.height() << ") ---\n";
        if (order.empty())
            out << "(no devices)\n";
        for (int index : order)
            printDevice(index, out);
    }

    // Insertion sort: most vulnerable first, ties by ID.
    void rankByVulnerability(ostream& out) const {
        vector<Device> sorted;
        for (const Device& d : devices)
            if (d.active)
                sorted.push_back(d);

        for (int i = 1; i < (int)sorted.size(); i++) {
            Device key = sorted[i];
            int j = i - 1;
            while (j >= 0 && (sorted[j].vulnerabilities < key.vulnerabilities ||
                              (sorted[j].vulnerabilities == key.vulnerabilities &&
                               sorted[j].id > key.id))) {
                sorted[j + 1] = sorted[j];
                j--;
            }
            sorted[j + 1] = key;
        }

        out << "--- Devices ranked by vulnerabilities (insertion sort) ---\n";
        if (sorted.empty())
            out << "(no devices)\n";
        for (int i = 0; i < (int)sorted.size(); i++)
            out << i + 1 << ". " << sorted[i].name << " (ID " << sorted[i].id << "): "
                << sorted[i].vulnerabilities << "\n";
    }

    void showConnections(ostream& out) const {
        out << "--- Network connections (" << linkCount() << " links) ---\n";
        vector<int> order;
        tree.inorder(order);
        for (int i : order) {
            out << devices[i].id << " " << devices[i].name << ": ";
            if (adj[i].empty())
                out << "(no links)";
            for (const Edge& e : adj[i])
                out << devices[e.to].id << "(risk " << e.risk << ") ";
            out << "\n";
        }
    }

    void showHashTables(ostream& out) const {
        idTable.print(out, "ID hash table");
        ipTable.print(out, "IP hash table");
    }

    // ---------------- graph algorithms ----------------

    // BFS: what an attacker can reach from a compromised device.
    void reachability(int id, ostream& out) {
        int start = indexOfId(id);
        if (start == -1) {
            out << "Device " << id << " not found.\n";
            return;
        }
        int n = (int)devices.size();
        vector<int> hops(n, -1);
        queue<int> q;
        hops[start] = 0;
        q.push(start);

        out << "--- Reachability from " << devices[start].name << " (BFS) ---\n";
        int reached = 0;
        while (!q.empty()) {
            int current = q.front();
            q.pop();
            reached++;
            out << devices[current].name << " (ID " << devices[current].id
                << ") | hops: " << hops[current] << "\n";
            for (const Edge& e : adj[current]) {
                if (hops[e.to] == -1) {
                    hops[e.to] = hops[current] + 1;
                    q.push(e.to);
                }
            }
        }

        out << "Reachable: " << reached << " of " << activeCount() << " devices.\n";
        string unreachable;
        for (int i = 0; i < n; i++)
            if (devices[i].active && hops[i] == -1)
                unreachable += " " + to_string(devices[i].id);
        if (!unreachable.empty())
            out << "Not reachable (different segment):" << unreachable << "\n";
    }

    // DFS: separate segments of the network.
    int segments(ostream& out) const {
        int n = (int)devices.size();
        vector<bool> visited(n, false);
        int count = 0;
        out << "--- Network segments (DFS) ---\n";
        vector<int> order;
        tree.inorder(order);
        for (int i : order) {
            if (!visited[i]) {
                count++;
                out << "Segment " << count << ":";
                dfs(i, visited, out);
                out << "\n";
            }
        }
        out << "Total segments: " << count << "\n";
        return count;
    }

    // Dijkstra: lowest total-risk path. Returns the total risk, or -1.
    int lowestRiskPath(int firstId, int lastId, ostream& out) {
        int start = indexOfId(firstId);
        int target = indexOfId(lastId);
        if (start == -1 || target == -1) {
            out << "Both devices must exist.\n";
            return -1;
        }

        int n = (int)devices.size();
        vector<int> dist(n, INT_MAX);
        vector<int> previous(n, -1);
        vector<bool> done(n, false);
        dist[start] = 0;

        for (int round = 0; round < n; round++) {
            int current = -1;
            for (int j = 0; j < n; j++)
                if (devices[j].active && !done[j] && (current == -1 || dist[j] < dist[current]))
                    current = j;
            if (current == -1 || dist[current] == INT_MAX)
                break;
            done[current] = true;
            for (const Edge& e : adj[current]) {
                if (!done[e.to] && dist[current] + e.risk < dist[e.to]) {
                    dist[e.to] = dist[current] + e.risk;
                    previous[e.to] = current;
                }
            }
        }

        out << "--- Lowest-risk path " << firstId << " -> " << lastId << " (Dijkstra) ---\n";
        if (dist[target] == INT_MAX) {
            out << "No available path: the devices are in different segments.\n";
            return -1;
        }
        vector<int> path;
        for (int v = target; v != -1; v = previous[v])
            path.push_back(v);
        for (int i = (int)path.size() - 1; i >= 0; i--) {
            out << devices[path[i]].name << " (" << devices[path[i]].id << ")";
            if (i > 0)
                out << " -> ";
        }
        out << "\nTotal risk: " << dist[target] << "\n";
        return dist[target];
    }

    // Kruskal's minimum spanning tree with union-find.
    // On a disconnected network this gives a minimum spanning forest.
    int minimumSpanningTree(ostream& out) const {
        struct Link { int a, b, risk; };
        vector<Link> links;
        for (int i = 0; i < (int)adj.size(); i++)
            for (const Edge& e : adj[i])
                if (i < e.to)
                    links.push_back({i, e.to, e.risk});

        sort(links.begin(), links.end(), [&](const Link& x, const Link& y) {
            if (x.risk != y.risk)
                return x.risk < y.risk;
            if (devices[x.a].id != devices[y.a].id)
                return devices[x.a].id < devices[y.a].id;
            return devices[x.b].id < devices[y.b].id;
        });

        vector<int> parent(devices.size());
        for (int i = 0; i < (int)parent.size(); i++)
            parent[i] = i;

        out << "--- Secure backbone: minimum spanning tree (Kruskal) ---\n";
        int total = 0, used = 0;
        for (const Link& l : links) {
            int ra = findRoot(parent, l.a);
            int rb = findRoot(parent, l.b);
            if (ra != rb) {
                parent[ra] = rb;
                total += l.risk;
                used++;
                out << devices[l.a].id << " " << devices[l.a].name << " - "
                    << devices[l.b].id << " " << devices[l.b].name
                    << " (risk " << l.risk << ")\n";
            }
        }
        int components = activeCount() - used;
        out << "Links kept: " << used << " of " << links.size()
            << ". Total backbone risk: " << total << "\n";
        if (components > 1)
            out << "The network is disconnected: this is a minimum spanning forest with "
                << components << " separate parts.\n";
        return total;
    }

    // Prim's minimum spanning tree: grow the tree from one device, always
    // adding the cheapest link to a device not yet in the tree. When a part
    // of the network is finished, start again from the next unvisited device.
    int primMST(ostream& out) const {
        int n = (int)devices.size();
        vector<bool> inTree(n, false);
        vector<int> best(n, INT_MAX);     // cheapest known link into the tree
        vector<int> from(n, -1);          // device at the other end of that link

        out << "--- Secure backbone: minimum spanning tree (Prim) ---\n";
        int total = 0, used = 0;
        for (int round = 0; round < n; round++) {
            int current = -1;
            for (int i = 0; i < n; i++)
                if (devices[i].active && !inTree[i] && best[i] != INT_MAX &&
                    (current == -1 || best[i] < best[current]))
                    current = i;
            if (current == -1) {          // start a new part of the network
                for (int i = 0; i < n && current == -1; i++)
                    if (devices[i].active && !inTree[i])
                        current = i;
                if (current == -1)
                    break;
            }
            inTree[current] = true;
            if (from[current] != -1) {
                total += best[current];
                used++;
                out << devices[from[current]].id << " " << devices[from[current]].name << " - "
                    << devices[current].id << " " << devices[current].name
                    << " (risk " << best[current] << ")\n";
            }
            for (const Edge& e : adj[current]) {
                if (!inTree[e.to] && e.risk < best[e.to]) {
                    best[e.to] = e.risk;
                    from[e.to] = current;
                }
            }
        }
        out << "Links kept: " << used << ". Total backbone risk: " << total << "\n";
        return total;
    }

    // Runs Kruskal and Prim and compares their total risk.
    void compareBackbones(ostream& out) const {
        int kruskal = minimumSpanningTree(out);
        out << "\n";
        int prim = primMST(out);
        out << "\nKruskal total " << kruskal << ", Prim total " << prim << ": "
            << (kruskal == prim ? "same minimum total risk" : "DIFFERENT totals") << "\n";
    }

    // ---------------- alerts (max heap) ----------------

    bool addAlert(int severity, int deviceId, const string& message, ostream& out) {
        if (severity < 1 || severity > 10) {
            out << "Severity must be between 1 and 10.\n";
            return false;
        }
        if (indexOfId(deviceId) == -1) {
            out << "Device " << deviceId << " not found.\n";
            return false;
        }
        if (message.empty()) {
            out << "Alert message cannot be empty.\n";
            return false;
        }
        alertCounter++;
        alerts.push({severity, alertCounter, deviceId, message});
        out << "Alert #" << alertCounter << " queued (severity " << severity << ", device "
            << deviceId << "). Alerts waiting: " << alerts.size() << "\n";
        return true;
    }

    void showAlerts(ostream& out) const {
        out << "--- Alerts waiting (" << alerts.size() << ", highest severity first) ---\n";
        for (const Alert& a : alerts.inPriorityOrder())
            out << "#" << a.order << " severity " << a.severity << " | device " << a.deviceId
                << " | " << a.message << "\n";
    }

    bool processNextAlert(ostream& out) {
        if (alerts.empty()) {
            out << "No alerts to process.\n";
            return false;
        }
        Alert a = alerts.pop();
        out << "Processing alert #" << a.order << ": severity " << a.severity << " | device "
            << a.deviceId << " | " << a.message << "\n";
        return true;
    }

    void processAllAlerts(ostream& out) {
        out << "--- Processing all alerts by severity ---\n";
        if (alerts.empty())
            out << "No alerts to process.\n";
        while (!alerts.empty())
            processNextAlert(out);
    }

    // ---------------- ordinary tasks (FIFO queue) ----------------

    bool addTask(const string& task, ostream& out) {
        if (task.empty()) {
            out << "Task description cannot be empty.\n";
            return false;
        }
        if (!tasks.enqueue(task)) {
            out << "Task queue is full (" << TaskQueue::CAPACITY << " tasks).\n";
            return false;
        }
        out << "Task queued. Tasks waiting: " << tasks.size() << "\n";
        return true;
    }

    bool runNextTask(ostream& out) {
        string task;
        if (!tasks.dequeue(task)) {
            out << "No tasks waiting.\n";
            return false;
        }
        out << "Running task: " << task << " (tasks left: " << tasks.size() << ")\n";
        return true;
    }

    void showTasks(ostream& out) const {
        out << "--- Tasks waiting (" << tasks.size() << ", first in first out) ---\n";
        for (int i = 0; i < tasks.size(); i++)
            out << i + 1 << ". " << tasks.at(i) << "\n";
    }

    void summary(ostream& out) const {
        out << "Network: " << networkName << " | devices: " << activeCount()
            << " | links: " << linkCount() << " | alerts: " << alerts.size()
            << " | tasks: " << tasks.size() << " | undo steps: " << undoStack.size() << "\n";
    }

    void printDevice(int index, ostream& out) const {
        const Device& d = devices[index];
        out << d.id << " | " << d.name << " | " << d.ip << " | vulnerabilities: "
            << d.vulnerabilities << " | links: " << adj[index].size() << "\n";
    }

    // Helpers used by the tests to check both directions of a link.
    bool hasLink(int firstId, int secondId) {
        int a = indexOfId(firstId), b = indexOfId(secondId);
        if (a == -1 || b == -1)
            return false;
        return findEdge(a, b) != -1 && findEdge(b, a) != -1;
    }

    // Static helpers so the interfaces can validate text input.
    static bool toInt(const string& text, int& value) {
        string s = trim(text);
        if (s.empty() || s.size() > 9)
            return false;
        int start = (s[0] == '-') ? 1 : 0;
        if (start == 1 && s.size() == 1)
            return false;
        for (int i = start; i < (int)s.size(); i++)
            if (s[i] < '0' || s[i] > '9')
                return false;
        value = stoi(s);
        return true;
    }

    static string trim(const string& s) {
        int a = 0, b = (int)s.size() - 1;
        while (a <= b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n'))
            a++;
        while (b >= a && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n'))
            b--;
        return s.substr(a, b - a + 1);
    }

private:
    static vector<string> split(const string& line, char sep) {
        vector<string> parts;
        string part;
        stringstream ss(line);
        while (getline(ss, part, sep))
            parts.push_back(trim(part));
        if (parts.empty())
            parts.push_back("");
        return parts;
    }

    int findEdge(int a, int b) const {
        for (int i = 0; i < (int)adj[a].size(); i++)
            if (adj[a][i].to == b)
                return i;
        return -1;
    }

    void eraseEdge(int from, int to) {
        for (int i = 0; i < (int)adj[from].size(); i++) {
            if (adj[from][i].to == to) {
                adj[from].erase(adj[from].begin() + i);
                return;
            }
        }
    }

    // Removes every link of a device from BOTH adjacency lists and
    // returns them so they can be restored by undo.
    vector<SavedLink> cutAllLinks(int index) {
        vector<SavedLink> links;
        for (const Edge& e : adj[index]) {
            links.push_back({devices[index].id, devices[e.to].id, e.risk});
            eraseEdge(e.to, index);
        }
        adj[index].clear();
        return links;
    }

    void restoreDevice(const Device& d) {
        // the removed device keeps its slot, so it is reactivated in place
        int index = -1;
        for (int i = 0; i < (int)devices.size(); i++)
            if (!devices[i].active && devices[i].id == d.id && devices[i].ip == d.ip)
                index = i;
        if (index == -1) {
            index = (int)devices.size();
            devices.push_back(d);
            adj.push_back(vector<Edge>());
        }
        devices[index] = d;
        devices[index].active = true;
        idTable.insert(to_string(d.id), index);
        ipTable.insert(d.ip, index);
        tree.insert(d.id, index);
    }

    void dfs(int current, vector<bool>& visited, ostream& out) const {
        visited[current] = true;
        out << " " << devices[current].id;
        for (const Edge& e : adj[current])
            if (!visited[e.to])
                dfs(e.to, visited, out);
    }

    static int findRoot(vector<int>& parent, int x) {
        while (parent[x] != x) {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        return x;
    }
};

#endif
