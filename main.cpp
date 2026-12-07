#include <climits>
#include <algorithm>
#include <iostream>
#include <vector>
#include <queue>
#include <string>
using namespace std;

struct Device {
    int id;
    string name;
    string ip;
    int vulnerabilities;
};

struct Edge {
    int to;
    int risk;
};

vector<Device> devices;
vector<vector<Edge>> network;

int findDevice(int id) {
    for (int i = 0; i < devices.size(); i++) {
        if (devices[i].id == id)
            return i;
    }
    return -1;
}

void addDevice(int id, string name, string ip, int vulnerabilities) {
    if (findDevice(id) != -1)
        return;

    devices.push_back({id, name, ip, vulnerabilities});
    network.push_back(vector<Edge>());
}

void connectDevices(int first, int second, int risk) {
    int a = findDevice(first);
    int b = findDevice(second);

    if (a == -1 || b == -1 || a == b || risk < 0)
        return;

    network[a].push_back({b, risk});
    network[b].push_back({a, risk});
}

void showDevices() {
    cout << "\n--- Network Devices ---\n";

    for (const Device& d : devices) {
        cout << d.id << " | " << d.name
             << " | " << d.ip
             << " | Vulnerabilities: "
             << d.vulnerabilities << endl;
    }
}

void showConnections() {
    cout << "\n--- Network Connections ---\n";

    for (int i = 0; i < devices.size(); i++) {
        cout << devices[i].name << ": ";

        for (const Edge& e : network[i]) {
            cout << devices[e.to].name
                 << "(Risk: " << e.risk << ") ";
        }

        cout << endl;
    }
}

void bfs(int id) {
    int start = findDevice(id);

    if (start == -1) {
        cout << "Device not found.\n";
        return;
    }

    vector<int> distance(devices.size(), -1);
    queue<int> q;

    distance[start] = 0;
    q.push(start);

    cout << "\n--- Compromised Device Reachability (BFS) ---\n";

    while (!q.empty()) {
        int current = q.front();
        q.pop();

        cout << devices[current].name
             << " | Hops: " << distance[current] << endl;

        for (const Edge& e : network[current]) {
            if (distance[e.to] == -1) {
                distance[e.to] = distance[current] + 1;
                q.push(e.to);
            }
        }
    }
}


void dfs(int current, vector<bool>& visited) {
    visited[current] = true;
    cout << devices[current].name << " ";

    for (const Edge& e : network[current]) {
        if (!visited[e.to])
            dfs(e.to, visited);
    }
}

void showSegments() {
    vector<bool> visited(devices.size(), false);
    int segments = 0;

    cout << "\n--- Network Segments (DFS) ---\n";

    for (int i = 0; i < devices.size(); i++) {
        if (!visited[i]) {
            segments++;
            cout << "Segment " << segments << ": ";
            dfs(i, visited);
            cout << endl;
        }
    }

    cout << "Total segments: " << segments << endl;
}

void lowestRiskPath(int first, int last) {
    int start = findDevice(first);
    int target = findDevice(last);

    if (start == -1 || target == -1) {
        cout << "Device not found.\n";
        return;
    }

    int n = devices.size();
    vector<int> dist(n, INT_MAX);
    vector<int> previous(n, -1);
    vector<bool> visited(n, false);

    dist[start] = 0;

    for (int i = 0; i < n; i++) {
        int current = -1;

        for (int j = 0; j < n; j++) {
            if (!visited[j] &&
                (current == -1 || dist[j] < dist[current]))
                current = j;
        }

        if (current == -1 || dist[current] == INT_MAX)
            break;

        visited[current] = true;

        for (const Edge& e : network[current]) {
            if (!visited[e.to] &&
                dist[current] + e.risk < dist[e.to]) {
                dist[e.to] = dist[current] + e.risk;
                previous[e.to] = current;
            }
        }
    }

    cout << "\n--- Lowest Risk Path (Dijkstra) ---\n";

    if (dist[target] == INT_MAX) {
        cout << "No available path.\n";
        return;
    }

    vector<int> path;

    for (int v = target; v != -1; v = previous[v])
        path.push_back(v);

    for (int i = (int)path.size() - 1; i >= 0; i--) {
        cout << devices[path[i]].name;

        if (i > 0)
            cout << " -> ";
    }

    cout << "\nTotal risk: " << dist[target] << endl;
}

struct Alert {
    string message;
    int severity;

    bool operator<(const Alert& other) const {
        return severity < other.severity;
    }
};

priority_queue<Alert> alerts;

void processAlerts() {
    cout << "\n--- Security Alerts ---\n";

    while (!alerts.empty()) {
        Alert a = alerts.top();
        alerts.pop();

        cout << "Severity " << a.severity
             << ": " << a.message << endl;
    }
}

void sortByVulnerabilities() {
    vector<Device> sorted = devices;

    for (int i = 0; i < (int)sorted.size() - 1; i++) {
        for (int j = 0; j < (int)sorted.size() - i - 1; j++) {
            if (sorted[j].vulnerabilities <
                sorted[j + 1].vulnerabilities) {
                swap(sorted[j], sorted[j + 1]);
            }
        }
    }

    cout << "\n--- Devices Ranked by Vulnerabilities ---\n";

    for (const Device& d : sorted) {
        cout << d.name << ": "
             << d.vulnerabilities << endl;
    }
}


int main() {
    cout << "CyberGuard - Network Defense Simulator\n";

    addDevice(1, "Router", "192.168.1.1", 1);
    addDevice(2, "Firewall", "192.168.1.2", 0);
    addDevice(3, "Web Server", "192.168.1.3", 3);
    addDevice(4, "Database", "192.168.1.4", 2);
    addDevice(5, "Workstation", "192.168.1.5", 4);
    addDevice(6, "Backup Server", "192.168.1.6", 1);

    connectDevices(1, 2, 2);
    connectDevices(2, 3, 3);
    connectDevices(2, 5, 5);
    connectDevices(3, 4, 4);
    connectDevices(4, 6, 2);
    connectDevices(5, 3, 6);

    showDevices();
    showConnections();
    bfs(5);

    showSegments();
lowestRiskPath(1, 6);

alerts.push({"Suspicious login attempt", 3});
alerts.push({"Workstation compromised", 9});
alerts.push({"Unexpected network traffic", 5});

processAlerts();
sortByVulnerabilities();

    return 0;
}
