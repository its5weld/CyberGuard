// CyberGuard - Network Defense Simulator (Windows interface)
// CS1121 Computer Science II - Final Project
// Khalid Alhamami
//
// A plain Win32 window. Every button calls the same Network functions
// from include/cyberguard.h that the console program uses, and shows
// their real output.

#include <windows.h>
#include "../include/cyberguard.h"

Network net;

HWND deviceList, output, statusLine;
HWND inId, inSecond, inNumber, inName, inIp, inVuln, inText;
HFONT uiFont, monoFont;

enum {
    BTN_LOAD_ORIGINAL = 100, BTN_LOAD_LARGE, BTN_LOAD_DISCONNECTED,
    BTN_SEARCH_ID, BTN_SEARCH_IP, BTN_ADD, BTN_REMOVE,
    BTN_CONNECT, BTN_DISCONNECT, BTN_ISOLATE, BTN_UNDO,
    BTN_BFS, BTN_DFS, BTN_ROUTE, BTN_MST,
    BTN_ADD_ALERT, BTN_SHOW_ALERTS, BTN_NEXT_ALERT, BTN_ALL_ALERTS,
    BTN_ADD_TASK, BTN_NEXT_TASK, BTN_LIST_ID, BTN_RANK,
    BTN_CONNECTIONS, BTN_HASH,
    LIST_DEVICES = 300
};

// ---------- small helpers ----------

string getText(HWND box) {
    char buffer[512];
    GetWindowTextA(box, buffer, sizeof(buffer));
    return Network::trim(buffer);
}

void setText(HWND box, const string& text) { SetWindowTextA(box, text.c_str()); }

// Reads a whole number from a box; reports a clear error if it is not one.
bool readNumber(HWND box, const string& label, int& value, ostream& out) {
    if (Network::toInt(getText(box), value))
        return true;
    out << "Invalid input: \"" << label << "\" must be a whole number.\n";
    return false;
}

string exeFolder() {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    string p = path;
    size_t slash = p.find_last_of("\\/");
    return (slash == string::npos) ? "." : p.substr(0, slash);
}

string dataFile(const string& name) {
    string folder = exeFolder();
    string candidates[] = {folder + "\\data\\" + name, folder + "\\..\\data\\" + name,
                           "data\\" + name, "..\\data\\" + name};
    for (const string& c : candidates) {
        ifstream f(c);
        if (f)
            return c;
    }
    return "data\\" + name;
}

void refreshDevices() {
    SendMessageA(deviceList, LB_RESETCONTENT, 0, 0);
    vector<int> order;
    net.tree.inorder(order);                      // AVL order = sorted by ID
    for (int i : order) {
        const Device& d = net.devices[i];
        string line = to_string(d.id) + "  |  " + d.name + "  |  " + d.ip +
                      "  |  vuln " + to_string(d.vulnerabilities) +
                      "  |  links " + to_string(net.adj[i].size());
        SendMessageA(deviceList, LB_ADDSTRING, 0, (LPARAM)line.c_str());
    }
    stringstream s;
    net.summary(s);
    string text = s.str();
    if (!text.empty() && text.back() == '\n')
        text.pop_back();
    setText(statusLine, text);
}

void showOutput(const string& title, const string& body) {
    string text = "> " + title + "\r\n";
    for (char c : body) {
        if (c == '\n')
            text += "\r\n";
        else
            text += c;
    }
    setText(output, text);
    refreshDevices();
}

// ---------- the button actions: each one calls the C++ core ----------

void runAction(int button) {
    stringstream out;
    string title;
    int id, second, number;

    switch (button) {
    case BTN_LOAD_ORIGINAL:
        title = "Load original 6-device network";
        net.loadFromFile(dataFile("original6.txt"), out);
        break;
    case BTN_LOAD_LARGE:
        title = "Load larger 20-device network";
        net.loadFromFile(dataFile("large20.txt"), out);
        break;
    case BTN_LOAD_DISCONNECTED:
        title = "Load disconnected network";
        net.loadFromFile(dataFile("disconnected.txt"), out);
        break;
    case BTN_SEARCH_ID:
        title = "Search by ID (hash table)";
        if (readNumber(inId, "Device ID", id, out))
            net.searchById(id, out);
        break;
    case BTN_SEARCH_IP:
        title = "Search by IP (hash table)";
        net.searchByIp(getText(inIp), out);
        break;
    case BTN_ADD:
        title = "Add device";
        if (readNumber(inId, "Device ID", id, out) &&
            readNumber(inVuln, "Vulnerabilities", number, out))
            net.addDevice(id, getText(inName), getText(inIp), number, out);
        break;
    case BTN_REMOVE:
        title = "Remove device";
        if (getText(inId).empty() && !getText(inIp).empty())
            net.removeDeviceByIp(getText(inIp), out);
        else if (readNumber(inId, "Device ID", id, out))
            net.removeDevice(id, out);
        break;
    case BTN_CONNECT:
        title = "Connect devices";
        if (readNumber(inId, "Device ID", id, out) &&
            readNumber(inSecond, "Second ID", second, out) &&
            readNumber(inNumber, "Risk / Severity", number, out))
            net.connect(id, second, number, out);
        break;
    case BTN_DISCONNECT:
        title = "Disconnect devices";
        if (readNumber(inId, "Device ID", id, out) &&
            readNumber(inSecond, "Second ID", second, out))
            net.disconnect(id, second, out);
        break;
    case BTN_ISOLATE:
        title = "Isolate compromised device";
        if (readNumber(inId, "Device ID", id, out))
            net.isolate(id, out);
        break;
    case BTN_UNDO:
        title = "Undo last action (stack)";
        net.undo(out);
        break;
    case BTN_BFS:
        title = "Reachability (BFS)";
        if (readNumber(inId, "Device ID", id, out))
            net.reachability(id, out);
        break;
    case BTN_DFS:
        title = "Network segments (DFS)";
        net.segments(out);
        break;
    case BTN_ROUTE:
        title = "Lowest-risk route (Dijkstra)";
        if (readNumber(inId, "Device ID", id, out) &&
            readNumber(inSecond, "Second ID", second, out))
            net.lowestRiskPath(id, second, out);
        break;
    case BTN_MST:
        title = "Secure backbone (Kruskal and Prim MST)";
        net.compareBackbones(out);
        break;
    case BTN_ADD_ALERT:
        title = "Add security alert (max heap)";
        if (readNumber(inNumber, "Risk / Severity", number, out) &&
            readNumber(inId, "Device ID", id, out))
            net.addAlert(number, id, getText(inText), out);
        if (!net.alerts.empty())
            net.showAlerts(out);
        break;
    case BTN_SHOW_ALERTS:
        title = "Show alerts";
        net.showAlerts(out);
        break;
    case BTN_NEXT_ALERT:
        title = "Process next alert";
        net.processNextAlert(out);
        net.showAlerts(out);
        break;
    case BTN_ALL_ALERTS:
        title = "Process all alerts";
        net.processAllAlerts(out);
        break;
    case BTN_ADD_TASK:
        title = "Add ordinary task (FIFO queue)";
        net.addTask(getText(inText), out);
        net.showTasks(out);
        break;
    case BTN_NEXT_TASK:
        title = "Run next task";
        net.runNextTask(out);
        net.showTasks(out);
        break;
    case BTN_LIST_ID:
        title = "Devices by ID (AVL tree)";
        net.listById(out);
        break;
    case BTN_RANK:
        title = "Rank by vulnerability (insertion sort)";
        net.rankByVulnerability(out);
        break;
    case BTN_CONNECTIONS:
        title = "Network connections";
        net.showConnections(out);
        break;
    case BTN_HASH:
        title = "Hash tables (linear probing)";
        net.showHashTables(out);
        break;
    default:
        return;
    }
    showOutput(title, out.str());
}

// ---------- window layout ----------

HWND makeControl(HWND parent, const char* cls, const char* text, DWORD style,
                 int x, int y, int w, int h, int id, HFONT font) {
    HWND c = CreateWindowExA(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                             parent, (HMENU)(INT_PTR)id, GetModuleHandle(NULL), NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)font, TRUE);
    return c;
}

HWND makeInput(HWND parent, const char* label, int x, int y, int w) {
    makeControl(parent, "STATIC", label, 0, x, y + 3, 110, 20, 0, uiFont);
    return makeControl(parent, "EDIT", "", WS_BORDER | ES_AUTOHSCROLL, x + 112, y, w, 23, 0, uiFont);
}

void buildWindow(HWND hwnd) {
    uiFont = CreateFontA(-15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                         CLEARTYPE_QUALITY, 0, "Segoe UI");
    monoFont = CreateFontA(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                           CLEARTYPE_QUALITY, FIXED_PITCH, "Consolas");

    // left side: network, device list, inputs
    makeControl(hwnd, "STATIC", "Network:", 0, 12, 14, 70, 20, 0, uiFont);
    makeControl(hwnd, "BUTTON", "Original (6)", 0, 80, 10, 100, 28, BTN_LOAD_ORIGINAL, uiFont);
    makeControl(hwnd, "BUTTON", "Larger (20)", 0, 185, 10, 100, 28, BTN_LOAD_LARGE, uiFont);
    makeControl(hwnd, "BUTTON", "Disconnected", 0, 290, 10, 110, 28, BTN_LOAD_DISCONNECTED, uiFont);

    makeControl(hwnd, "STATIC", "Devices (sorted by ID from the AVL tree) - click one to fill Device ID:",
                0, 12, 48, 420, 20, 0, uiFont);
    deviceList = makeControl(hwnd, "LISTBOX", "", WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
                             12, 70, 420, 300, LIST_DEVICES, uiFont);

    int y = 380;
    inId = makeInput(hwnd, "Device ID", 12, y, 120);
    inSecond = makeInput(hwnd, "Second ID", 12, y + 30, 120);
    inNumber = makeInput(hwnd, "Risk / Severity", 12, y + 60, 120);
    inName = makeInput(hwnd, "Name", 12, y + 90, 300);
    inIp = makeInput(hwnd, "IP address", 12, y + 120, 300);
    inVuln = makeInput(hwnd, "Vulnerabilities", 12, y + 150, 120);
    inText = makeInput(hwnd, "Alert / task text", 12, y + 180, 300);

    // right side: buttons in groups
    struct B { const char* text; int id; };
    B groups[][4] = {
        {{"Search by ID", BTN_SEARCH_ID}, {"Search by IP", BTN_SEARCH_IP},
         {"Add device", BTN_ADD}, {"Remove device", BTN_REMOVE}},
        {{"Connect", BTN_CONNECT}, {"Disconnect", BTN_DISCONNECT},
         {"Isolate device", BTN_ISOLATE}, {"Undo", BTN_UNDO}},
        {{"Reachability (BFS)", BTN_BFS}, {"Segments (DFS)", BTN_DFS},
         {"Lowest-risk route", BTN_ROUTE}, {"Backbone (MST)", BTN_MST}},
        {{"Add alert", BTN_ADD_ALERT}, {"Show alerts", BTN_SHOW_ALERTS},
         {"Process next alert", BTN_NEXT_ALERT}, {"Process all alerts", BTN_ALL_ALERTS}},
        {{"Add task", BTN_ADD_TASK}, {"Run next task", BTN_NEXT_TASK},
         {"List by ID (AVL)", BTN_LIST_ID}, {"Rank by vulnerability", BTN_RANK}},
        {{"Show connections", BTN_CONNECTIONS}, {"Hash tables", BTN_HASH}, {"", 0}, {"", 0}},
    };
    for (int r = 0; r < 6; r++)
        for (int c = 0; c < 4; c++)
            if (groups[r][c].id != 0)
                makeControl(hwnd, "BUTTON", groups[r][c].text, 0, 450 + c * 162, 10 + r * 34,
                            156, 28, groups[r][c].id, uiFont);

    output = makeControl(hwnd, "EDIT", "",
                         WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                         450, 218, 640, 372, 0, monoFont);
    statusLine = makeControl(hwnd, "STATIC", "", 0, 12, 600, 1080, 22, 0, uiFont);
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        buildWindow(hwnd);
        runAction(BTN_LOAD_ORIGINAL);
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == LIST_DEVICES && HIWORD(wParam) == LBN_SELCHANGE) {
            int sel = (int)SendMessageA(deviceList, LB_GETCURSEL, 0, 0);
            if (sel != LB_ERR) {
                char line[512];
                SendMessageA(deviceList, LB_GETTEXT, sel, (LPARAM)line);
                string s = line;
                setText(inId, s.substr(0, s.find(' ')));
            }
        } else if (HIWORD(wParam) == BN_CLICKED) {
            runAction(id);
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC:
        if ((HWND)lParam == output)                   // keep the read-only output white
            return (LRESULT)GetStockObject(WHITE_BRUSH);
        break;
    case WM_DESTROY:
        DeleteObject(uiFont);
        DeleteObject(monoFont);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int show) {
    WNDCLASSA wc = {};
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = instance;
    wc.lpszClassName = "CyberGuardWindow";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    RegisterClassA(&wc);

    HWND hwnd = CreateWindowExA(0, "CyberGuardWindow",
                                "CyberGuard - Network Defense Simulator",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                40, 10, 1120, 670,
                                NULL, NULL, instance, NULL);
    ShowWindow(hwnd, show);

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0)) {
        if (!IsDialogMessageA(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
    }
    return 0;
}
