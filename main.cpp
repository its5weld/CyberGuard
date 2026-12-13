// CyberGuard - Network Defense Simulator (console version)
// CS1121 Computer Science II - Final Project
// Khalid Alhamami
//
// --echo prints each input line, for scripted runs:
//   CyberGuard.exe --echo < tests\script_original.txt

#include "include/cyberguard.h"

Network net;
bool echoInput = false;

// Reads one line. Returns false at end of input.
bool readLine(const string& prompt, string& line) {
    cout << prompt;
    if (!getline(cin, line)) {
        cout << "\n";
        return false;
    }
    if (!line.empty() && line.back() == '\r')
        line.pop_back();
    if (echoInput)
        cout << line << "\n";
    return true;
}

// Keeps asking until a whole number is typed. Returns false at end of input.
bool readInt(const string& prompt, int& value) {
    string line;
    while (readLine(prompt, line)) {
        if (Network::toInt(line, value))
            return true;
        cout << "Invalid input: please type a whole number.\n";
    }
    return false;
}

string findDataFile(const string& name) {
    string candidates[] = {"data/" + name, "../data/" + name, "../../data/" + name};
    for (const string& path : candidates) {
        ifstream test(path);
        if (test)
            return path;
    }
    return "data/" + name;
}

void showMenu() {
    cout << "\n================ CyberGuard Menu ================\n";
    net.summary(cout);
    cout << " 1  Load network file          12  Undo last action\n"
         << " 2  List devices by ID (AVL)   13  Reachability (BFS)\n"
         << " 3  Rank by vulnerability      14  Network segments (DFS)\n"
         << " 4  Show connections           15  Lowest-risk path (Dijkstra)\n"
         << " 5  Search device by ID        16  Backbone (Kruskal + Prim)\n"
         << " 6  Search device by IP        17  Add security alert\n"
         << " 7  Add device                 18  Show alerts\n"
         << " 8  Remove device              19  Process next alert\n"
         << " 9  Connect devices            20  Process all alerts\n"
         << "10  Disconnect devices         21  Add ordinary task\n"
         << "11  Isolate compromised device 22  Run next task / show tasks\n"
         << "23  Show hash tables            0  Exit\n";
}

void loadMenu() {
    cout << "  1 = original 6-device network\n"
         << "  2 = larger 20-device network\n"
         << "  3 = disconnected network\n"
         << "  or type a file path\n";
    string choice;
    if (!readLine("Network: ", choice))
        return;
    choice = Network::trim(choice);
    string path;
    if (choice == "1")
        path = findDataFile("original6.txt");
    else if (choice == "2")
        path = findDataFile("large20.txt");
    else if (choice == "3")
        path = findDataFile("disconnected.txt");
    else
        path = choice;
    net.loadFromFile(path, cout);
}

int main(int argc, char* argv[]) {
    for (int i = 1; i < argc; i++)
        if (string(argv[i]) == "--echo")
            echoInput = true;

    cout << "CyberGuard - Network Defense Simulator\n";
    net.loadFromFile(findDataFile("original6.txt"), cout);

    while (true) {
        showMenu();
        int choice;
        if (!readInt("Choose an option: ", choice))
            break;

        int id, second, number;
        string text, name, ip;

        switch (choice) {
        case 0:
            cout << "Goodbye.\n";
            return 0;
        case 1:
            loadMenu();
            break;
        case 2:
            net.listById(cout);
            break;
        case 3:
            net.rankByVulnerability(cout);
            break;
        case 4:
            net.showConnections(cout);
            break;
        case 5:
            if (readInt("Device ID: ", id))
                net.searchById(id, cout);
            break;
        case 6:
            if (readLine("IP address: ", ip))
                net.searchByIp(Network::trim(ip), cout);
            break;
        case 7:
            if (readInt("New device ID: ", id) && readLine("Name: ", name) &&
                readLine("IP address: ", ip) && readInt("Vulnerability count: ", number))
                net.addDevice(id, Network::trim(name), Network::trim(ip), number, cout);
            break;
        case 8:
            if (readLine("Device ID or IP address to remove: ", text)) {
                text = Network::trim(text);
                if (Network::toInt(text, id))
                    net.removeDevice(id, cout);
                else
                    net.removeDeviceByIp(text, cout);
            }
            break;
        case 9:
            if (readInt("First device ID: ", id) && readInt("Second device ID: ", second) &&
                readInt("Risk (1-100): ", number))
                net.connect(id, second, number, cout);
            break;
        case 10:
            if (readInt("First device ID: ", id) && readInt("Second device ID: ", second))
                net.disconnect(id, second, cout);
            break;
        case 11:
            if (readInt("Compromised device ID: ", id))
                net.isolate(id, cout);
            break;
        case 12:
            net.undo(cout);
            break;
        case 13:
            if (readInt("Compromised device ID: ", id))
                net.reachability(id, cout);
            break;
        case 14:
            net.segments(cout);
            break;
        case 15:
            if (readInt("Start device ID: ", id) && readInt("Destination device ID: ", second))
                net.lowestRiskPath(id, second, cout);
            break;
        case 16:
            net.compareBackbones(cout);
            break;
        case 17:
            if (readInt("Severity (1-10): ", number) && readInt("Device ID: ", id) &&
                readLine("Message: ", text))
                net.addAlert(number, id, Network::trim(text), cout);
            break;
        case 18:
            net.showAlerts(cout);
            break;
        case 19:
            net.processNextAlert(cout);
            break;
        case 20:
            net.processAllAlerts(cout);
            break;
        case 21:
            if (readLine("Task description: ", text))
                net.addTask(Network::trim(text), cout);
            break;
        case 22:
            net.runNextTask(cout);
            net.showTasks(cout);
            break;
        case 23:
            net.showHashTables(cout);
            break;
        default:
            cout << "Invalid option: choose a number from 0 to 23.\n";
        }
    }
    cout << "End of input. Goodbye.\n";
    return 0;
}
