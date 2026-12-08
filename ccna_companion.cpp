// =============================================================================
//  CCNA Companion - your study partner for Cisco CCNA 200-301
//  Single-file C++17 / Win32 application
//
//  Build (MSYS2 / MinGW-w64 on Windows):
//    windres resources/app.rc -O coff -o app.res
//    g++ -std=c++17 -O2 -municode -mwindows -static ccna_companion.cpp app.res
//        -o CCNA_Companion.exe -lcomctl32 -lcomdlg32 -lshell32 -lgdi32
// =============================================================================
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>

#include <algorithm>
#include <ctime>
#include <fstream>
#include <functional>
#include <map>
#include <set>



// #############################################################################
//  PART 1 - NETWORKING ENGINE (subnetting, VLSM, IPv6, converters, config builder)
// #############################################################################
// core.hpp - CCNA Companion: networking math & generators (platform independent)
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <iomanip>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace cc {
using std::string;
using std::vector;
typedef uint32_t u32;
typedef uint64_t u64;

// ---------------------------------------------------------------- helpers
inline string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}
inline string lower(string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
inline bool isNumber(const string& s) {
    if (s.empty() || s.size() > 9) return false;
    for (char c : s) if (!isdigit((unsigned char)c)) return false;
    return true;
}
inline vector<string> tokens(string s, const string& seps = " \t\r\n,;") {
    vector<string> r; string cur;
    for (char c : s) {
        if (seps.find(c) != string::npos) { if (!cur.empty()) r.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) r.push_back(cur);
    return r;
}
inline string rep(char c, int n) { return string(n, c); }
inline string pad(const string& s, size_t w) { return s.size() >= w ? s + " " : s + string(w - s.size(), ' '); }

// ---------------------------------------------------------------- IPv4
inline bool parseIP(const string& s, u32& ip) {
    vector<string> parts; string cur;
    for (char c : s) { if (c == '.') { parts.push_back(cur); cur.clear(); } else cur += c; }
    parts.push_back(cur);
    if (parts.size() != 4) return false;
    ip = 0;
    for (auto& p : parts) {
        if (p.empty() || p.size() > 3) return false;
        for (char c : p) if (!isdigit((unsigned char)c)) return false;
        int v = std::stoi(p);
        if (v > 255) return false;
        ip = (ip << 8) | (u32)v;
    }
    return true;
}
inline string ipStr(u32 ip) {
    std::ostringstream o;
    o << ((ip >> 24) & 255) << '.' << ((ip >> 16) & 255) << '.' << ((ip >> 8) & 255) << '.' << (ip & 255);
    return o.str();
}
inline string ipBin(u32 ip, int prefix = -1) {
    string r;
    for (int i = 31; i >= 0; --i) {
        r += ((ip >> i) & 1) ? '1' : '0';
        int pos = 32 - i;
        if (prefix >= 0 && pos == prefix && pos != 32) r += '|';
        if (i % 8 == 0 && i != 0) r += '.';
    }
    return r;
}
inline u32 maskOf(int p) { return p == 0 ? 0u : (0xFFFFFFFFu << (32 - p)); }
inline bool maskToPrefix(u32 m, int& p) {
    u32 inv = ~m;
    if ((inv & (inv + 1)) != 0) return false;
    p = 0;
    for (int i = 31; i >= 0; --i) if ((m >> i) & 1) ++p;
    return true;
}
inline u64 blockSize(int p) { return 1ull << (32 - p); }
inline u64 usableHosts(int p) { return p == 32 ? 1 : p == 31 ? 2 : blockSize(p) - 2; }
inline char ipClass(u32 ip) {
    int o = ip >> 24;
    return o < 128 ? 'A' : o < 192 ? 'B' : o < 224 ? 'C' : o < 240 ? 'D' : 'E';
}
inline string ipType(u32 ip) {
    auto in = [&](const char* net, int p) { u32 n; parseIP(net, n); return (ip & maskOf(p)) == n; };
    if (in("0.0.0.0", 8)) return "\"This\" network (0.0.0.0/8)";
    if (in("127.0.0.0", 8)) return "Loopback (127.0.0.0/8)";
    if (in("10.0.0.0", 8)) return "Private - RFC 1918 (10.0.0.0/8)";
    if (in("172.16.0.0", 12)) return "Private - RFC 1918 (172.16.0.0/12)";
    if (in("192.168.0.0", 16)) return "Private - RFC 1918 (192.168.0.0/16)";
    if (in("169.254.0.0", 16)) return "Link-local / APIPA (169.254.0.0/16)";
    if (in("100.64.0.0", 10)) return "Shared / CGNAT (100.64.0.0/10)";
    if (in("224.0.0.0", 4)) return "Multicast - Class D";
    if (ip == 0xFFFFFFFFu) return "Limited broadcast";
    if (in("240.0.0.0", 4)) return "Reserved - Class E";
    return "Public";
}
inline int classfulPrefix(u32 ip) {
    char c = ipClass(ip);
    return c == 'A' ? 8 : c == 'B' ? 16 : c == 'C' ? 24 : -1;
}
inline string cidr(u32 n, int p) { return ipStr(n) + "/" + std::to_string(p); }

// "a.b.c.d/nn" | "a.b.c.d m.m.m.m" | "a.b.c.d nn" | "a.b.c.d" (classful)
inline bool parseNetwork(string s, u32& ip, int& p, string& err, string* note = nullptr) {
    for (char& c : s) if (c == '/' || c == '\\') c = ' ';
    auto t = tokens(s, " \t\r\n");
    if (t.empty()) { err = "Please enter an IP address."; return false; }
    if (t.size() > 2) { err = "Too many values."; return false; }
    if (!parseIP(t[0], ip)) { err = "Invalid IP address: " + t[0]; return false; }
    if (t.size() == 1) {
        p = classfulPrefix(ip);
        if (p < 0) { err = "Class D/E address has no default mask."; return false; }
        if (note) *note = "(No mask given - classful default /" + std::to_string(p) + " used)\n";
        return true;
    }
    if (isNumber(t[1])) {
        p = std::stoi(t[1]);
        if (p > 32) { err = "Prefix must be 0-32."; return false; }
        return true;
    }
    u32 m;
    if (!parseIP(t[1], m)) { err = "Invalid mask: " + t[1]; return false; }
    if (!maskToPrefix(m, p)) { err = "Mask is not contiguous (invalid subnet mask)."; return false; }
    return true;
}
inline vector<std::pair<u32, int>> rangeToCidrs(u64 start, u64 end) {
    vector<std::pair<u32, int>> r;
    while (start <= end) {
        int p = 32;
        while (p > 0) {
            u64 sz = 1ull << (32 - (p - 1));
            if ((start & (sz - 1)) != 0 || start + sz - 1 > end) break;
            --p;
        }
        r.push_back({(u32)start, p});
        start += 1ull << (32 - p);
    }
    return r;
}

// ---------------------------------------------------------------- subnet calculator
inline string subnetInfo(u32 ip, int p) {
    std::ostringstream o;
    u32 mask = maskOf(p), wild = ~mask, net = ip & mask, bc = net | wild;
    u32 first = p == 32 ? net : p == 31 ? net : net + 1;
    u32 last = p == 32 ? net : p == 31 ? bc : bc - 1;
    auto row = [&](const string& k, const string& v) { o << "  " << pad(k, 22) << ": " << v << "\n"; };
    o << rep('=', 72) << "\n  SUBNET INFORMATION\n" << rep('=', 72) << "\n";
    row("IP address", ipStr(ip));
    row("Class / Type", string(1, ipClass(ip)) + "  |  " + ipType(ip));
    row("Prefix (CIDR)", "/" + std::to_string(p));
    row("Subnet mask", ipStr(mask));
    row("Wildcard mask", ipStr(wild));
    row("Network address", ipStr(net));
    row("Broadcast address", p >= 31 ? string("N/A") : ipStr(bc));
    row("First usable host", ipStr(first));
    row("Last usable host", ipStr(last));
    row("Total addresses", std::to_string(blockSize(p)));
    row("Usable hosts", std::to_string(usableHosts(p)) + (p == 31 ? " (point-to-point RFC 3021)" : p == 32 ? " (host route)" : ""));
    row("Network / host bits", std::to_string(p) + " / " + std::to_string(32 - p));
    int cp = classfulPrefix(ip);
    if (cp > 0 && p > cp)
        row("Bits borrowed", std::to_string(p - cp) + " from classful /" + std::to_string(cp) + " -> " +
            std::to_string(1ull << (p - cp)) + " subnets");
    if (p % 8 != 0) {
        int oct = (p - 1) / 8 + 1;
        int mag = 256 - (int)((mask >> (8 * (4 - oct))) & 255);
        row("Interesting octet", std::to_string(oct) + "   block size (magic number) = " + std::to_string(mag));
    }
    o << "\n  Binary  ( | = network/host boundary )\n";
    row("IP", ipBin(ip, p));
    row("Mask", ipBin(mask, p));
    row("Network", ipBin(net, p));
    row("Broadcast", ipBin(bc, p));
    o << rep('=', 72) << "\n";
    return o.str();
}

inline string listSubnets(u32 net, int p, int np) {
    std::ostringstream o;
    u64 count = 1ull << (np - p), inc = blockSize(np);
    o << rep('-', 78) << "\n";
    o << "  Original network : " << cidr(net, p) << "  (" << ipStr(maskOf(p)) << ")\n";
    o << "  New prefix       : /" << np << "   mask " << ipStr(maskOf(np)) << "   wildcard " << ipStr(~maskOf(np)) << "\n";
    o << "  Bits borrowed    : " << (np - p) << "\n";
    o << "  Number of subnets: " << count << "\n";
    o << "  Block size       : " << inc << " addresses\n";
    o << "  Usable hosts/sub : " << usableHosts(np) << "\n";
    o << rep('-', 78) << "\n";
    o << "  " << pad("#", 7) << pad("Network", 21) << pad("First host", 17) << pad("Last host", 17) << "Broadcast\n";
    o << rep('-', 78) << "\n";
    const u64 LIMIT = 512;
    for (u64 i = 0; i < count; ++i) {
        if (count > LIMIT && i == LIMIT - 2) {
            o << "  ... (" << (count - LIMIT) << " subnets not shown) ...\n";
            i = count - 2;
        }
        u32 n = (u32)(net + i * inc), b = (u32)(n + inc - 1);
        u32 f = np >= 31 ? n : n + 1, l = np >= 31 ? b : b - 1;
        o << "  " << pad(std::to_string(i + 1), 7) << pad(cidr(n, np), 21) << pad(ipStr(f), 17) << pad(ipStr(l), 17)
          << (np >= 31 ? string("N/A") : ipStr(b)) << "\n";
    }
    o << rep('-', 78) << "\n";
    return o.str();
}

// mode: 0 info only, 1 by number of subnets, 2 by hosts per subnet, 3 by new prefix
inline string subnetCalc(const string& input, int mode, const string& valueIn) {
    u32 ip; int p; string err, note;
    if (!parseNetwork(input, ip, p, err, &note)) return "[!] " + err +
        "\n\nExamples:  192.168.1.130/26   10.0.0.5 255.255.0.0   172.16.5.4 20   192.168.1.1";
    string out = note + subnetInfo(ip, p);
    if (mode == 0) return out;
    string value = trim(valueIn);
    u32 net = ip & maskOf(p);
    if (!isNumber(value)) return out + "\n[!] Enter a number in the 'Value' box.";
    long long v = std::stoll(value);
    int np = -1;
    std::ostringstream o;
    if (mode == 1) {
        if (v < 1) return out + "\n[!] Number must be >= 1";
        int bits = 0;
        while ((1ll << bits) < v) ++bits;
        np = p + bits;
        if (np > 32) return out + "\n[!] Not possible: needs " + std::to_string(bits) + " bits, only " + std::to_string(32 - p) + " host bits available.";
        o << "\n  Need " << v << " subnets -> borrow " << bits << " bit(s)  (2^" << bits << " = " << (1ll << bits) << " subnets)\n";
    } else if (mode == 2) {
        if (v < 1) return out + "\n[!] Number must be >= 1";
        int b = 2;
        while (b <= 32 && ((1ll << b) - 2) < v) ++b;
        np = 32 - b;
        if (b > 32 || np < p) return out + "\n[!] Not possible: " + cidr(net, p) + " has only " + std::to_string(usableHosts(p)) + " usable hosts.";
        o << "\n  Need " << v << " hosts -> " << b << " host bits  (2^" << b << " - 2 = " << ((1ll << b) - 2) << " hosts)\n";
    } else {
        np = (int)v;
        if (np < p || np > 32) return out + "\n[!] New prefix must be between " + std::to_string(p) + " and 32.";
    }
    if (np - p > 24) return out + "\n[!] Too many subnets to list.";
    return out + o.str() + listSubnets(net, p, np);
}

// ---------------------------------------------------------------- VLSM
inline string vlsmCalc(const string& netIn, const string& reqIn, bool genConfig) {
    u32 ip; int p; string err, note;
    if (!parseNetwork(netIn, ip, p, err, &note)) return "[!] " + err;
    u32 net = ip & maskOf(p);
    u64 endA = (u64)net + blockSize(p) - 1;
    struct Req { string name; long long hosts; };
    vector<Req> reqs;
    int i = 0;
    for (auto& t : tokens(reqIn)) {
        ++i;
        string name = "Net-" + std::to_string(i), h = t;
        size_t c = t.find(':');
        if (c == string::npos) c = t.find('=');
        if (c != string::npos) { name = t.substr(0, c); h = t.substr(c + 1); }
        if (!isNumber(h) || std::stoll(h) < 1) return "[!] Invalid host count: " + t +
            "\n\nFormat:  100 50 20 2 2     or     SALES:100 HR:50 IT:20 WAN1:2 WAN2:2";
        reqs.push_back({name, std::stoll(h)});
    }
    if (reqs.empty()) return "[!] Enter the host requirements.\n\nFormat:  100 50 20 2 2   or   SALES:100 HR:50 WAN1:2";
    std::stable_sort(reqs.begin(), reqs.end(), [](const Req& a, const Req& b) { return a.hosts > b.hosts; });

    struct Al { Req r; u32 n; int p; };
    vector<Al> out;
    u64 cur = net;
    std::ostringstream o, warn;
    bool ok = true;
    for (auto& r : reqs) {
        int b = 2;
        while (b <= 32 && ((1ll << b) - 2) < r.hosts) ++b;
        int np = 32 - b;
        u64 sz = 1ull << b;
        cur = (cur + sz - 1) & ~(sz - 1);
        if (b > 32 || np < p || cur + sz - 1 > endA) {
            warn << "\n[!] NOT ENOUGH SPACE for " << r.name << " (" << r.hosts << " hosts needs /" << np << " = " << sz
                 << " addresses). Use a bigger major network.\n";
            ok = false;
            break;
        }
        out.push_back({r, (u32)cur, np});
        cur += sz;
    }
    o << note << rep('=', 116) << "\n  VLSM RESULT for " << cidr(net, p) << "  (" << blockSize(p) << " addresses) - allocated largest first\n" << rep('=', 116) << "\n";
    o << "  " << pad("Name", 12) << pad("Need", 7) << pad("Usable", 7) << pad("Network", 20) << pad("Mask", 17)
      << pad("First (GW)", 17) << pad("Last host", 17) << "Broadcast\n" << rep('-', 116) << "\n";
    u64 used = 0, need = 0;
    for (auto& a : out) {
        u64 sz = blockSize(a.p);
        u32 b = (u32)(a.n + sz - 1);
        used += sz; need += a.r.hosts;
        o << "  " << pad(a.r.name.substr(0, 11), 12) << pad(std::to_string(a.r.hosts), 7) << pad(std::to_string(usableHosts(a.p)), 7)
          << pad(cidr(a.n, a.p), 20) << pad(ipStr(maskOf(a.p)), 17) << pad(ipStr(a.n + 1), 17) << pad(ipStr(b - 1), 17) << ipStr(b) << "\n";
    }
    o << rep('-', 116) << "\n";
    if (!out.empty()) {
        o << std::fixed << std::setprecision(1);
        o << "  Addresses allocated : " << used << " of " << blockSize(p) << "  (" << 100.0 * used / blockSize(p) << "% of major network)\n";
        o << "  Hosts requested     : " << need << "  (efficiency inside blocks " << 100.0 * need / used << "%)\n";
    }
    if (ok) {
        if (cur <= endA) {
            o << "  Free space left     : " << (endA - cur + 1) << " addresses -> ";
            auto fr = rangeToCidrs(cur, endA);
            for (size_t k = 0; k < fr.size(); ++k) o << (k ? ", " : "") << cidr(fr[k].first, fr[k].second);
            o << "\n";
        } else o << "  Free space left     : 0 (network fully used)\n";
    }
    o << warn.str();
    if (genConfig && !out.empty()) {
        o << "\n" << rep('=', 60) << "\n  EXAMPLE ROUTER CONFIG (first usable = gateway)\n" << rep('=', 60) << "\n";
        int v = 0, wan = 0;
        for (auto& a : out) {
            if (a.p >= 31) continue;
            if (a.p == 30) {
                o << "interface s0/0/" << wan++ << "            ! " << a.r.name << " (point-to-point)\n"
                  << " ip address " << ipStr(a.n + 1) << " " << ipStr(maskOf(a.p)) << "    ! peer: " << ipStr(a.n + 2) << "\n no shutdown\n!\n";
                continue;
            }
            v += 10;
            o << "interface g0/0." << v << "            ! " << a.r.name << "\n encapsulation dot1Q " << v << "\n ip address "
              << ipStr(a.n + 1) << " " << ipStr(maskOf(a.p)) << "\n!\n"
              << "ip dhcp excluded-address " << ipStr(a.n + 1) << "\nip dhcp pool " << a.r.name << "\n network " << ipStr(a.n) << " "
              << ipStr(maskOf(a.p)) << "\n default-router " << ipStr(a.n + 1) << "\n dns-server 8.8.8.8\n!\n";
        }
        o << "interface g0/0\n no shutdown\n!\nrouter ospf 1\n";
        for (auto& a : out) o << " network " << ipStr(a.n) << " " << ipStr(~maskOf(a.p)) << " area 0\n";
    }
    return o.str();
}

// ---------------------------------------------------------------- route summarization
inline string summarize(const string& in) {
    vector<std::pair<u32, int>> nets;
    for (auto& t : tokens(in)) {
        string s = t;
        u32 ip; int p; string err;
        if (!parseNetwork(s, ip, p, err)) return "[!] " + err + "  (" + t + ")\n\nEnter one network per line, e.g.\n172.16.0.0/24\n172.16.1.0/24\n172.16.2.0/24\n172.16.3.0/24";
        nets.push_back({ip & maskOf(p), p});
    }
    if (nets.size() < 2) return "[!] Enter at least two networks (one per line, with /prefix).";
    std::sort(nets.begin(), nets.end());
    int common = 32;
    for (auto& n : nets) common = std::min(common, n.second);
    for (size_t i = 1; i < nets.size(); ++i) {
        u32 diff = nets[0].first ^ nets[i].first;
        int same = 0;
        for (int b = 31; b >= 0 && !((diff >> b) & 1); --b) ++same;
        common = std::min(common, same);
    }
    u32 sum = nets[0].first & maskOf(common);
    std::ostringstream o;
    o << "  Networks (binary, | = common bits):\n";
    for (auto& n : nets) o << "  " << pad(cidr(n.first, n.second), 20) << ipBin(n.first, common) << "\n";
    o << "\n  Common (matching) bits : " << common << "\n";
    o << "  SUMMARY ROUTE          : " << cidr(sum, common) << "   mask " << ipStr(maskOf(common)) << "\n";
    o << "  Wildcard               : " << ipStr(~maskOf(common)) << "\n\n";
    // coverage check
    vector<std::pair<u64, u64>> r;
    for (auto& n : nets) r.push_back({n.first, (u64)n.first + blockSize(n.second) - 1});
    std::sort(r.begin(), r.end());
    u64 covered = 0, lastEnd = 0; bool first = true;
    for (auto& x : r) {
        if (first || x.first > lastEnd) { covered += x.second - x.first + 1; lastEnd = x.second; first = false; }
        else if (x.second > lastEnd) { covered += x.second - lastEnd; lastEnd = x.second; }
    }
    if (covered == blockSize(common)) o << "  [OK] Exact summary - it covers only the networks you listed.\n";
    else o << "  [i] The summary also includes " << (blockSize(common) - covered)
           << " addresses NOT in your list (possible black-hole / overlap).\n";
    o << "\n  Static summary route example:\n    ip route " << ipStr(sum) << " " << ipStr(maskOf(common)) << " <next-hop>\n";
    o << "  EIGRP: ip summary-address eigrp 100 " << ipStr(sum) << " " << ipStr(maskOf(common)) << "\n";
    o << "  OSPF (on ABR): area 1 range " << ipStr(sum) << " " << ipStr(maskOf(common)) << "\n";
    return o.str();
}

// ---------------------------------------------------------------- converters
inline string toBin(u64 v, int width = 0) {
    string s;
    do { s = char('0' + (v & 1)) + s; v >>= 1; } while (v);
    while ((int)s.size() < width) s = "0" + s;
    return s;
}
inline string convertNumber(const string& inRaw) {
    string in = lower(trim(inRaw));
    std::ostringstream o;
    if (in.empty()) return "[!] Enter a value: 200 | 0b11001000 | 11001000 | 0xC8 | 192.168.1.1 | 11000000.10101000.00000001.00000001";
    u32 ip;
    if (parseIP(in, ip)) {
        o << "  Dotted decimal : " << ipStr(ip) << "\n  Binary         : " << ipBin(ip) << "\n  Hex            : ";
        for (int i = 3; i >= 0; --i) o << std::uppercase << std::hex << std::setw(2) << std::setfill('0') << ((ip >> (8 * i)) & 255) << (i ? "." : "");
        o << std::dec << "\n  32-bit integer : " << ip << "\n\n  Octet  Decimal  Binary     Hex\n";
        for (int i = 3; i >= 0; --i) {
            int v = (ip >> (8 * i)) & 255;
            o << "  " << (4 - i) << "      " << pad(std::to_string(v), 9) << toBin(v, 8) << "   " << std::uppercase << std::hex << v << std::dec << "\n";
        }
        o << "\n  Bit values: 128 64 32 16 8 4 2 1\n";
        return o.str();
    }
    if (std::count(in.begin(), in.end(), '.') == 3) {
        auto parts = tokens(in, ".");
        if (parts.size() == 4) {
            u32 v = 0; bool good = true;
            for (auto& x : parts) {
                if (x.size() > 8 || x.find_first_not_of("01") != string::npos) good = false;
                else v = (v << 8) | (u32)std::stoul(x, nullptr, 2);
            }
            if (good) return "  Binary IP -> " + ipStr(v) + "\n\n" + convertNumber(ipStr(v));
        }
    }
    u64 v = 0;
    try {
        if (in.rfind("0x", 0) == 0) v = std::stoull(in.substr(2), nullptr, 16);
        else if (in.rfind("0b", 0) == 0) v = std::stoull(in.substr(2), nullptr, 2);
        else if (in.size() >= 5 && in.find_first_not_of("01") == string::npos) v = std::stoull(in, nullptr, 2);
        else if (in.find_first_not_of("0123456789") == string::npos) v = std::stoull(in);
        else if (in.find_first_not_of("0123456789abcdef") == string::npos) v = std::stoull(in, nullptr, 16);
        else return "[!] Unknown format.";
    } catch (...) { return "[!] Number too large / invalid."; }
    o << "  Decimal : " << v << "\n  Binary  : " << toBin(v, v < 256 ? 8 : 0) << "\n  Hex     : 0x" << std::uppercase << std::hex << v << std::dec << "\n";
    if (v <= 255) {
        o << "\n  128 64 32 16  8  4  2  1\n  ";
        for (int b = 7; b >= 0; --b) o << std::setw(b == 7 ? 3 : 3) << ((v >> b) & 1);
        o << "\n";
        int cnt = 0; bool contiguous = true, seenZero = false;
        for (int b = 7; b >= 0; --b) { if ((v >> b) & 1) { ++cnt; if (seenZero) contiguous = false; } else seenZero = true; }
        if (contiguous) o << "\n  Valid mask octet: yes (" << cnt << " bits)\n";
    }
    if (v <= 0xFFFFFFFFull) o << "  As IPv4 : " << ipStr((u32)v) << "\n";
    return o.str();
}

inline string wildcardTool(const string& inRaw) {
    string in = trim(inRaw);
    if (!in.empty() && in[0] == '/') in = in.substr(1);
    std::ostringstream o;
    u32 m; int p;
    if (isNumber(in) && std::stoi(in) <= 32) p = std::stoi(in);
    else if (parseIP(in, m)) {
        if (maskToPrefix(m, p)) {}
        else if (maskToPrefix(~m, p)) {
            o << "  Input looks like a WILDCARD mask.\n";
        } else return "[!] Not a valid mask or wildcard (bits must be contiguous).\n    Note: ACL wildcards can be non-contiguous, e.g. 0.0.254.255 - this tool handles standard ones.";
    } else return "[!] Enter a prefix (/27), a mask (255.255.255.224) or a wildcard (0.0.0.31)";
    o << "  Prefix   : /" << p << "\n  Mask     : " << ipStr(maskOf(p)) << "\n  Wildcard : " << ipStr(~maskOf(p))
      << "\n  Hosts    : " << usableHosts(p) << "\n\n  wildcard = 255.255.255.255 - mask\n  ACL / OSPF example: network 192.168.1.0 " << ipStr(~maskOf(p)) << " area 0\n";
    return o.str();
}

inline string rangeTool(const string& a, const string& b) {
    u32 x, y;
    if (!parseIP(trim(a), x) || !parseIP(trim(b), y)) return "[!] Enter two IP addresses (start and end).";
    if (x > y) std::swap(x, y);
    std::ostringstream o;
    o << "  Range " << ipStr(x) << " - " << ipStr(y) << "  (" << ((u64)y - x + 1) << " addresses)\n  Minimal CIDR blocks:\n";
    for (auto& c : rangeToCidrs(x, y)) o << "    " << pad(cidr(c.first, c.second), 20) << ipStr(maskOf(c.second)) << "\n";
    return o.str();
}

// ---------------------------------------------------------------- IPv6
inline bool parseIPv6(string s, std::array<uint16_t, 8>& a, int& prefix) {
    prefix = -1;
    size_t sl = s.find('/');
    if (sl != string::npos) {
        string ps = s.substr(sl + 1);
        if (!isNumber(ps) || std::stoi(ps) > 128) return false;
        prefix = std::stoi(ps);
        s = s.substr(0, sl);
    }
    s = lower(trim(s));
    if (s.empty()) return false;
    size_t dc = s.find("::");
    if (dc != string::npos && s.find("::", dc + 1) != string::npos) return false;
    auto parseSide = [](const string& x, vector<uint16_t>& v) {
        if (x.empty()) return true;
        vector<string> parts; string cur;
        for (char c : x) { if (c == ':') { parts.push_back(cur); cur.clear(); } else cur += c; }
        parts.push_back(cur);
        for (auto& p : parts) {
            if (p.empty() || p.size() > 4 || p.find_first_not_of("0123456789abcdef") != string::npos) return false;
            v.push_back((uint16_t)std::stoul(p, nullptr, 16));
        }
        return true;
    };
    vector<uint16_t> L, R;
    if (dc == string::npos) {
        if (!parseSide(s, L) || L.size() != 8) return false;
    } else {
        if (!parseSide(s.substr(0, dc), L) || !parseSide(s.substr(dc + 2), R)) return false;
        if (L.size() + R.size() > 7) return false;
    }
    a.fill(0);
    for (size_t i = 0; i < L.size(); ++i) a[i] = L[i];
    for (size_t i = 0; i < R.size(); ++i) a[8 - R.size() + i] = R[i];
    return true;
}
inline string v6full(const std::array<uint16_t, 8>& a) {
    std::ostringstream o;
    for (int i = 0; i < 8; ++i) o << (i ? ":" : "") << std::hex << std::setw(4) << std::setfill('0') << a[i];
    return o.str();
}
inline string v6short(const std::array<uint16_t, 8>& a) {
    int bs = -1, bl = 0;
    for (int i = 0; i < 8;) {
        if (a[i] == 0) { int j = i; while (j < 8 && a[j] == 0) ++j; if (j - i > bl) { bl = j - i; bs = i; } i = j; }
        else ++i;
    }
    if (bl < 2) bs = -1;
    std::ostringstream o;
    for (int i = 0; i < 8; ++i) {
        if (i == bs) { o << "::"; i += bl - 1; continue; }
        if (i && !(bs >= 0 && i == bs + bl)) o << ":";
        o << std::hex << a[i];
    }
    return o.str();
}
inline string v6type(const std::array<uint16_t, 8>& a) {
    bool zero = true; for (int i = 0; i < 7; ++i) if (a[i]) zero = false;
    if (zero && a[7] == 1) return "Loopback (::1)";
    if (zero && a[7] == 0) return "Unspecified (::)";
    if ((a[0] & 0xffc0) == 0xfe80) return "Link-local unicast (fe80::/10)";
    if ((a[0] & 0xfe00) == 0xfc00) return "Unique local unicast (fc00::/7) - private";
    if ((a[0] & 0xff00) == 0xff00) {
        if (v6short(a) == "ff02::1") return "Multicast - all nodes (ff02::1)";
        if (v6short(a) == "ff02::2") return "Multicast - all routers (ff02::2)";
        if (a[0] == 0xff02 && a[5] == 1 && (a[6] & 0xff00) == 0xff00) return "Multicast - solicited-node (ff02::1:ffxx:xxxx)";
        return "Multicast (ff00::/8)";
    }
    if (a[0] == 0x2001 && a[1] == 0x0db8) return "Documentation prefix (2001:db8::/32) - global unicast format";
    if ((a[0] & 0xe000) == 0x2000) return "Global unicast (2000::/3) - public";
    return "Other / reserved";
}
inline string ipv6Tool(const string& in) {
    std::array<uint16_t, 8> a; int p;
    if (!parseIPv6(trim(in), a, p)) return "[!] Invalid IPv6 address.\n\nExamples: 2001:db8:acad:1::1/64   fe80::1   2001:0DB8:0000:0000:0000:FF00:0042:8329";
    std::ostringstream o;
    o << "  Full (expanded)   : " << v6full(a) << "\n  Compressed        : " << v6short(a) << "\n  Type              : " << v6type(a) << "\n";
    if (p >= 0) {
        std::array<uint16_t, 8> n = a;
        for (int b = 0; b < 128; ++b) if (b >= p) n[b / 16] &= (uint16_t)~(1u << (15 - b % 16));
        o << "  Prefix            : /" << p << "\n  Network prefix    : " << v6short(n) << "/" << p << "\n";
        if (p == 64) o << "  Interface ID      : " << std::hex << a[4] << ":" << a[5] << ":" << a[6] << ":" << a[7] << std::dec << "\n";
        if (p <= 64) {
            o << "  /64 subnets inside: 2^" << (64 - p) << "\n";
        }
    }
    o << "\n  Rules: 1) remove leading zeros in each hextet  2) replace ONE longest run of\n"
         "         all-zero hextets with ::  3) use lowercase (RFC 5952)\n";
    o << "\n  Hextets:\n";
    for (int i = 0; i < 8; ++i) o << "   " << i + 1 << ": " << std::hex << std::setw(4) << std::setfill('0') << a[i] << std::dec << std::setfill(' ')
                                << "  = " << toBin(a[i], 16) << "\n";
    return o.str();
}
inline string eui64Tool(const string& macIn, const string& prefixIn) {
    string hex;
    for (char c : lower(macIn)) if (isxdigit((unsigned char)c)) hex += c; else if (c != '.' && c != ':' && c != '-' && c != ' ') return "[!] Invalid MAC address.";
    if (hex.size() != 12) return "[!] MAC must have 12 hex digits, e.g. 0011.2233.4455 or 00-11-22-33-44-55";
    std::ostringstream o;
    string a = hex.substr(0, 6), b = hex.substr(6);
    string withFF = a + "fffe" + b;
    int first = std::stoi(withFF.substr(0, 2), nullptr, 16);
    int flipped = first ^ 0x02;
    std::ostringstream fb; fb << std::hex << std::setw(2) << std::setfill('0') << flipped;
    string iid = fb.str() + withFF.substr(2);
    string iidStr = iid.substr(0, 4) + ":" + iid.substr(4, 4) + ":" + iid.substr(8, 4) + ":" + iid.substr(12, 4);
    o << "  Step 1  MAC                 : " << hex.substr(0, 4) << "." << hex.substr(4, 4) << "." << hex.substr(8) << "\n";
    o << "  Step 2  split in half       : " << a << " | " << b << "\n";
    o << "  Step 3  insert FFFE         : " << a << "fffe" << b << "\n";
    o << "  Step 4  flip 7th bit (U/L)  : " << withFF.substr(0, 2) << " (" << toBin(first, 8) << ") -> " << fb.str() << " (" << toBin(flipped, 8) << ")\n";
    o << "  Interface ID (64 bits)      : " << iidStr << "\n";
    std::array<uint16_t, 8> pfx; int pl;
    string pin = trim(prefixIn);
    if (pin.empty()) pin = "fe80::/64";
    if (!parseIPv6(pin, pfx, pl)) return o.str() + "\n[!] Invalid prefix (e.g. 2001:db8:acad:1::/64)";
    for (int i = 0; i < 4; ++i) pfx[4 + i] = (uint16_t)std::stoul(iid.substr(i * 4, 4), nullptr, 16);
    o << "\n  Prefix " << pin << "\n  EUI-64 address              : " << v6short(pfx) << "/64\n";
    std::array<uint16_t, 8> ll{}; ll[0] = 0xfe80;
    for (int i = 0; i < 4; ++i) ll[4 + i] = pfx[4 + i];
    o << "  Link-local (EUI-64)         : " << v6short(ll) << "\n";
    o << "\n  Cisco: interface g0/0 -> ipv6 address " << pin << " eui-64\n";
    return o.str();
}

// ---------------------------------------------------------------- cheat sheet
inline string cheatSheet() {
    std::ostringstream o;
    o << "CIDR / SUBNET MASK CHEAT SHEET\n" << pad("Prefix", 8) << pad("Subnet mask", 18) << pad("Wildcard", 18) << pad("Addresses", 13) << "Usable hosts\n" << rep('-', 70) << "\n";
    for (int p = 8; p <= 32; ++p)
        o << pad("/" + std::to_string(p), 8) << pad(ipStr(maskOf(p)), 18) << pad(ipStr(~maskOf(p)), 18) << pad(std::to_string(blockSize(p)), 13) << usableHosts(p) << "\n";
    o << "\nPowers of 2: 2^1=2 2^2=4 2^3=8 2^4=16 2^5=32 2^6=64 2^7=128 2^8=256 2^9=512 2^10=1024\n"
         "Subnets = 2^borrowed bits     Hosts = 2^host bits - 2\n"
         "Block size = 256 - mask value in the interesting octet\n"
         "Wildcard = 255.255.255.255 - mask\n"
         "Mask octet values: 128 192 224 240 248 252 254 255\n";
    return o.str();
}

// ---------------------------------------------------------------- subnetting practice
struct SubnetQ { string question; vector<string> answers; string explanation; };

inline string norm(string s) {
    s = lower(trim(s));
    string r;
    for (char c : s) if (c != ' ') r += c;
    if (!r.empty() && r[0] == '/') r = r.substr(1);
    return r;
}
inline bool checkAnswer(const SubnetQ& q, const string& user) {
    string u = norm(user);
    for (auto& a : q.answers) if (norm(a) == u) return true;
    return false;
}

inline SubnetQ makeSubnetQuestion(int type, std::mt19937& rng) {
    auto R = [&](int a, int b) { return std::uniform_int_distribution<int>(a, b)(rng); };
    if (type < 0) type = R(0, 9);
    u32 ip; int p;
    int cls = R(0, 2);
    if (cls == 0) { ip = (192u << 24) | (168u << 16) | ((u32)R(0, 255) << 8) | (u32)R(1, 254); p = R(24, 30); }
    else if (cls == 1) { ip = (172u << 24) | ((u32)R(16, 31) << 16) | ((u32)R(0, 255) << 8) | (u32)R(1, 254); p = R(17, 30); }
    else { ip = (10u << 24) | ((u32)R(0, 255) << 16) | ((u32)R(0, 255) << 8) | (u32)R(1, 254); p = R(12, 30); }
    u32 mask = maskOf(p), net = ip & mask, bc = net | ~mask;
    string ipm = cidr(ip, p);
    SubnetQ q;
    string base = "  " + ipm + "  (mask " + ipStr(mask) + ")\n  network " + cidr(net, p) + ", broadcast " + ipStr(bc) +
                  ", block size " + std::to_string(blockSize(p) > 255 ? blockSize(p) / (p <= 16 ? 65536 : 256) : blockSize(p)) +
                  (p <= 16 ? " (in 2nd octet)" : p <= 24 ? " (in 3rd octet)" : "") + "\n";
    switch (type) {
    case 0: q.question = "What is the NETWORK address of host " + ipm + " ?";
        q.answers = {ipStr(net), cidr(net, p)}; break;
    case 1: q.question = "What is the BROADCAST address of " + ipm + " ?";
        q.answers = {ipStr(bc)}; break;
    case 2: q.question = "How many USABLE hosts are in the subnet " + ipm + " ?";
        q.answers = {std::to_string(usableHosts(p))};
        base += "  hosts = 2^" + std::to_string(32 - p) + " - 2 = " + std::to_string(usableHosts(p)) + "\n"; break;
    case 3: q.question = "What is the FIRST usable host of " + ipm + " ?";
        q.answers = {ipStr(net + 1)}; break;
    case 4: q.question = "What is the LAST usable host of " + ipm + " ?";
        q.answers = {ipStr(bc - 1)}; break;
    case 5: q.question = "Write the dotted-decimal SUBNET MASK for /" + std::to_string(p) + " :";
        q.answers = {ipStr(mask)}; break;
    case 6: {
        int b = R(2, 12);
        long long need = R((int)((1ll << (b - 1)) - 1), (int)((1ll << b) - 2));
        if (need < 1) need = 1;
        int hb = 2; while (((1ll << hb) - 2) < need) ++hb;
        q.question = "A LAN needs " + std::to_string(need) + " hosts. What is the LONGEST (smallest) prefix that fits?  (answer like /26)";
        q.answers = {"/" + std::to_string(32 - hb), std::to_string(32 - hb), ipStr(maskOf(32 - hb))};
        base = "  2^" + std::to_string(hb) + " - 2 = " + std::to_string((1ll << hb) - 2) + " >= " + std::to_string(need) +
               "  ->  " + std::to_string(hb) + " host bits -> /" + std::to_string(32 - hb) + " (" + ipStr(maskOf(32 - hb)) + ")\n";
        break;
    }
    case 7: q.question = "What is the WILDCARD mask for " + ipStr(mask) + " (/" + std::to_string(p) + ") ?";
        q.answers = {ipStr(~mask)}; base = "  255.255.255.255 - " + ipStr(mask) + " = " + ipStr(~mask) + "\n"; break;
    case 8: {
        int cp = classfulPrefix(ip);
        if (p <= cp) p = cp + R(1, 6);
        q.question = "The classful network " + cidr(ip & maskOf(cp), cp) + " is subnetted with /" + std::to_string(p) +
                     ". How many SUBNETS are created?";
        q.answers = {std::to_string(1ull << (p - cp))};
        base = "  borrowed bits = " + std::to_string(p) + " - " + std::to_string(cp) + " = " + std::to_string(p - cp) +
               "  ->  2^" + std::to_string(p - cp) + " = " + std::to_string(1ull << (p - cp)) + " subnets\n";
        break;
    }
    default: {
        bool valid = R(0, 1) == 1;
        u32 test;
        if (valid) test = net + 1 + (u32)R(0, (int)std::max<u64>(0, usableHosts(p) - 1));
        else test = R(0, 1) ? net : bc;
        if (R(0, 3) == 0) { test = bc + 1 + (u32)R(0, 3); valid = false; }
        q.question = "Is " + ipStr(test) + " a VALID host address in subnet " + cidr(net, p) + " ?  (yes / no)";
        bool really = test > net && test < bc;
        q.answers = {really ? "yes" : "no", really ? "y" : "n", really ? "نعم" : "لا"};
        base = "  subnet " + cidr(net, p) + "  hosts " + ipStr(net + 1) + " - " + ipStr(bc - 1) + ", broadcast " + ipStr(bc) + "\n";
        base += really ? "  It is between network and broadcast -> valid host.\n"
                       : (test == net ? "  It is the NETWORK address -> not a host.\n"
                          : test == bc ? "  It is the BROADCAST address -> not a host.\n" : "  It is outside the subnet range.\n");
    }
    }
    q.explanation = base;
    return q;
}

// ---------------------------------------------------------------- config builder
struct ConfigInput {
    string rName = "R1", sName = "S1", secret = "class", pass = "cisco", domain = "ccna.local", user = "admin", userPass = "Admin123";
    string vlans;           // lines: "10 SALES 192.168.10.0/24 f0/1-10"
    string trunkPort = "g0/1", lanIf = "g0/0", wanIf = "s0/0/0", wanIp, isp;
    int mgmtVlan = 99;
    int routing = 0;        // 0 none, 1 OSPF, 2 EIGRP, 3 RIPv2
    bool dhcp = true, nat = true, ssh = true, portsec = false, portfast = true;
};

inline string buildConfig(const ConfigInput& c) {
    struct V { int id; string name; u32 net; int p; string ports; };
    vector<V> vs;
    std::istringstream in(c.vlans);
    string ln;
    int lineNo = 0;
    while (std::getline(in, ln)) {
        ++lineNo;
        auto t = tokens(ln, " \t\r");
        if (t.empty()) continue;
        if (t.size() < 3 || !isNumber(t[0])) return "[!] VLAN line " + std::to_string(lineNo) + " format:  <id> <name> <network/prefix> [ports]\n    e.g. 10 SALES 192.168.10.0/24 f0/1-10";
        u32 ip; int p; string err;
        if (!parseNetwork(t[2], ip, p, err)) return "[!] VLAN line " + std::to_string(lineNo) + ": " + err;
        if (p > 30) return "[!] VLAN " + t[0] + ": prefix too small for hosts.";
        V v{std::stoi(t[0]), t[1], ip & maskOf(p), p, ""};
        for (size_t i = 3; i < t.size(); ++i) v.ports += (v.ports.empty() ? "" : " ") + t[i];
        if (v.id < 1 || v.id > 4094) return "[!] VLAN ID must be 1-4094.";
        vs.push_back(v);
    }
    if (vs.empty()) return "[!] Add at least one VLAN line, e.g.\n10 SALES 192.168.10.0/24 f0/1-10\n20 HR 192.168.20.0/24 f0/11-20\n99 MGMT 192.168.99.0/24";
    auto portRange = [](string s) {
        // "f0/1-10" -> "f0/1 - 10"
        size_t d = s.find('-');
        if (d != string::npos) s = s.substr(0, d) + " - " + s.substr(d + 1);
        return s;
    };
    u32 wip = 0, ispIp = 0; int wp = 30; string err;
    bool hasWan = !trim(c.wanIp).empty();
    if (hasWan && !parseNetwork(c.wanIp, wip, wp, err)) return "[!] WAN IP: " + err;
    if (hasWan && !trim(c.isp).empty() && !parseIP(trim(c.isp), ispIp)) return "[!] ISP gateway IP is invalid.";

    std::ostringstream S, R, P;
    string bar = rep('=', 64);
    // ---------------- switch
    S << bar << "\n! SWITCH " << c.sName << "  (paste in: enable > configure terminal)\n" << bar << "\n";
    S << "enable\nconfigure terminal\nhostname " << c.sName << "\nno ip domain-lookup\nenable secret " << c.secret
      << "\nservice password-encryption\nbanner motd # Authorized Access Only! #\n!\n";
    S << "line console 0\n password " << c.pass << "\n login\n logging synchronous\n exit\n!\n";
    for (auto& v : vs) S << "vlan " << v.id << "\n name " << v.name << "\n";
    S << "vlan 999\n name BLACKHOLE\n exit\n!\n";
    for (auto& v : vs) {
        if (v.ports.empty()) continue;
        for (auto& pr : tokens(v.ports, " ")) {
            S << "interface range " << portRange(pr) << "\n switchport mode access\n switchport access vlan " << v.id << "\n";
            if (c.portfast) S << " spanning-tree portfast\n spanning-tree bpduguard enable\n";
            if (c.portsec) S << " switchport port-security\n switchport port-security maximum 2\n switchport port-security mac-address sticky\n switchport port-security violation shutdown\n";
            S << " no shutdown\n";
        }
    }
    S << "!\ninterface " << c.trunkPort << "\n switchport mode trunk\n switchport trunk allowed vlan ";
    for (size_t i = 0; i < vs.size(); ++i) S << (i ? "," : "") << vs[i].id;
    S << "\n switchport nonegotiate\n no shutdown\n!\n";
    const V* mg = nullptr;
    for (auto& v : vs) if (v.id == c.mgmtVlan) mg = &v;
    if (mg) {
        S << "interface vlan " << mg->id << "\n ip address " << ipStr(mg->net + 2) << " " << ipStr(maskOf(mg->p)) << "\n no shutdown\n!\n"
          << "ip default-gateway " << ipStr(mg->net + 1) << "\n";
    }
    if (c.ssh) {
        S << "ip domain-name " << c.domain << "\nusername " << c.user << " privilege 15 secret " << c.userPass
          << "\ncrypto key generate rsa general-keys modulus 1024\nip ssh version 2\nline vty 0 15\n login local\n transport input ssh\n exit\n";
    } else S << "line vty 0 15\n password " << c.pass << "\n login\n exit\n";
    S << "end\ncopy running-config startup-config\n\n";

    // ---------------- router
    R << bar << "\n! ROUTER " << c.rName << "\n" << bar << "\n";
    R << "enable\nconfigure terminal\nhostname " << c.rName << "\nno ip domain-lookup\nenable secret " << c.secret
      << "\nservice password-encryption\nbanner motd # Authorized Access Only! #\n!\nline console 0\n password " << c.pass
      << "\n login\n logging synchronous\n exit\n!\n";
    R << "interface " << c.lanIf << "\n no shutdown\n!\n";
    for (auto& v : vs) {
        R << "interface " << c.lanIf << "." << v.id << "\n description " << v.name << "\n encapsulation dot1Q " << v.id
          << "\n ip address " << ipStr(v.net + 1) << " " << ipStr(maskOf(v.p)) << "\n";
        if (c.nat && hasWan) R << " ip nat inside\n";
        R << "!\n";
    }
    if (hasWan) {
        R << "interface " << c.wanIf << "\n description WAN to ISP\n ip address " << ipStr(wip) << " " << ipStr(maskOf(wp)) << "\n";
        if (c.nat) R << " ip nat outside\n";
        R << " no shutdown\n!\n";
        if (ispIp) R << "ip route 0.0.0.0 0.0.0.0 " << ipStr(ispIp) << "\n!\n";
    }
    if (c.dhcp) {
        for (auto& v : vs) {
            if (mg && v.id == mg->id) continue;
            R << "ip dhcp excluded-address " << ipStr(v.net + 1) << " " << ipStr(v.net + std::min<u32>(10, (u32)usableHosts(v.p) / 4 + 1)) << "\n";
        }
        for (auto& v : vs) {
            if (mg && v.id == mg->id) continue;
            R << "ip dhcp pool " << v.name << "\n network " << ipStr(v.net) << " " << ipStr(maskOf(v.p)) << "\n default-router "
              << ipStr(v.net + 1) << "\n dns-server 8.8.8.8\n domain-name " << c.domain << "\n";
        }
        R << "!\n";
    }
    if (c.nat && hasWan) {
        for (auto& v : vs) R << "access-list 1 permit " << ipStr(v.net) << " " << ipStr(~maskOf(v.p)) << "\n";
        R << "ip nat inside source list 1 interface " << c.wanIf << " overload\n!\n";
    }
    if (c.routing == 1) {
        R << "router ospf 1\n router-id 1.1.1.1\n";
        for (auto& v : vs) R << " network " << ipStr(v.net) << " " << ipStr(~maskOf(v.p)) << " area 0\n";
        for (auto& v : vs) R << " passive-interface " << c.lanIf << "." << v.id << "\n";
        if (hasWan && ispIp) R << " default-information originate\n";
        R << "!\n";
    } else if (c.routing == 2) {
        R << "router eigrp 100\n eigrp router-id 1.1.1.1\n no auto-summary\n";
        for (auto& v : vs) R << " network " << ipStr(v.net) << " " << ipStr(~maskOf(v.p)) << "\n";
        for (auto& v : vs) R << " passive-interface " << c.lanIf << "." << v.id << "\n";
        R << "!\n";
    } else if (c.routing == 3) {
        R << "router rip\n version 2\n no auto-summary\n";
        vector<string> done;
        for (auto& v : vs) {
            u32 cn = v.net & maskOf(classfulPrefix(v.net));
            if (std::find(done.begin(), done.end(), ipStr(cn)) == done.end()) { R << " network " << ipStr(cn) << "\n"; done.push_back(ipStr(cn)); }
        }
        if (hasWan && ispIp) R << " default-information originate\n";
        R << "!\n";
    }
    if (c.ssh) {
        R << "ip domain-name " << c.domain << "\nusername " << c.user << " privilege 15 secret " << c.userPass
          << "\ncrypto key generate rsa general-keys modulus 1024\nip ssh version 2\nline vty 0 4\n login local\n transport input ssh\n exit\n";
    } else R << "line vty 0 4\n password " << c.pass << "\n login\n exit\n";
    R << "end\ncopy running-config startup-config\n\n";

    // ---------------- PCs + verify
    P << bar << "\n! PC SETTINGS & VERIFICATION\n" << bar << "\n";
    for (auto& v : vs) {
        P << "VLAN " << pad(std::to_string(v.id), 5) << pad(v.name, 10) << " gateway " << pad(ipStr(v.net + 1), 16) << " mask " << ipStr(maskOf(v.p));
        if (c.dhcp && !(mg && v.id == mg->id)) P << "   -> PCs: IP Configuration = DHCP";
        else P << "   -> static e.g. " << ipStr(v.net + 10);
        P << "\n";
    }
    P << "\nVerify on " << c.sName << ": show vlan brief | show interfaces trunk | show ip interface brief"
      << (c.portsec ? " | show port-security" : "") << "\n";
    P << "Verify on " << c.rName << ": show ip interface brief | show ip route" << (c.dhcp ? " | show ip dhcp binding" : "")
      << (c.nat && hasWan ? " | show ip nat translations" : "") << (c.routing == 1 ? " | show ip ospf neighbor" : c.routing == 2 ? " | show ip eigrp neighbors" : "") << "\n";
    P << "PC test: ipconfig /renew -> ping " << ipStr(vs[0].net + 1) << (hasWan && ispIp ? " -> ping " + ipStr(ispIp) : string()) << "\n";
    if (c.ssh) P << "SSH test from a PC: ssh -l " << c.user << " " << ipStr(vs[0].net + 1) << "\n";
    return S.str() + R.str() + P.str();
}

}  // namespace cc

// #############################################################################
//  PART 2 - REFERENCE CONTENT (Packet Tracer commands, protocols)
// #############################################################################
#include <string>
#include <vector>
using std::string; using std::vector;
struct Topic { string title; string body; };

static vector<Topic> commandTopics() {
    return {
{"IOS modes, navigation, save & reset", R"~(
--- IOS MODES ---
Router>                              User EXEC mode
Router> enable                       -> Privileged EXEC   Router#
Router# configure terminal           -> Global config     Router(config)#
Router(config)# interface g0/0       -> Interface config  Router(config-if)#
Router(config)# line console 0       -> Line config       Router(config-line)#
Router(config)# router ospf 1        -> Routing config    Router(config-router)#
Router(config)# vlan 10              -> VLAN config       Switch(config-vlan)#

exit                    go back one level
end   (or Ctrl+Z)       return directly to Router#
?                       context-sensitive help (e.g.  show ?   ip ro?)
Tab                     auto-complete a command
do <command>            run an EXEC command from config mode  (do show ip int brief)
no <command>            remove / negate a command  (no shutdown, no ip address)
Ctrl+Shift+6            break a running ping / traceroute / lookup
show history            last commands typed

--- SAVE / BACKUP / ERASE ---
copy running-config startup-config    save (short: write memory / wr)
show running-config                   current config in RAM
show running-config | include hostname
show running-config | section interface
show startup-config                   saved config in NVRAM
erase startup-config                  delete saved config ...
reload                                ... then reboot = factory reset
delete flash:vlan.dat                 (switch) delete the VLAN database
copy running-config tftp:             backup to TFTP server (asks IP + filename)
copy tftp: running-config             restore from TFTP
show flash:                           files in flash
show version                          IOS version, uptime, config register, interfaces
)~"},

{"Basic device setup & security (passwords, banner, SSH)", R"~(
enable
configure terminal
 hostname R1
 no ip domain-lookup                      ! typo won't freeze the CLI doing DNS
 banner motd # Authorized Access Only! #
 enable secret class                      ! encrypted privileged password
 service password-encryption              ! encrypts all plain-text passwords (type 7)
 security passwords min-length 8
 login block-for 120 attempts 3 within 60 ! block login 120s after 3 fails in 60s
!
 line console 0
  password cisco
  login
  logging synchronous                     ! log messages don't break your typing
  exec-timeout 5 0                        ! 5 minutes idle logout
  exit
!
 line vty 0 4                             ! switch: line vty 0 15
  password cisco
  login
  transport input telnet ssh
  exit
end
copy running-config startup-config

--- SSH (secure remote access) ---
configure terminal
 hostname R1                              ! hostname must not be "Router"
 ip domain-name ccna.local                ! required for RSA keys
 username admin privilege 15 secret Admin123
 crypto key generate rsa general-keys modulus 1024   ! (>=768 for SSHv2)
 ip ssh version 2
 ip ssh time-out 60
 ip ssh authentication-retries 3
 line vty 0 4
  login local                             ! use local username database
  transport input ssh                     ! SSH only (no telnet)
end
Verify : show ip ssh      show ssh      show users
From PC: Desktop > Command Prompt >  ssh -l admin 192.168.1.1

--- Privilege / AAA local (extra) ---
 aaa new-model
 aaa authentication login default local
 username user1 privilege 1 secret pass1
)~"},

{"Router interfaces (Ethernet, Serial, Loopback, PPP)", R"~(
configure terminal
 interface g0/0
  description LAN-1 to Switch S1
  ip address 192.168.1.1 255.255.255.0
  no shutdown
  exit
!
 interface s0/0/0                         ! serial WAN link
  description WAN to R2
  ip address 10.0.0.1 255.255.255.252
  clock rate 64000                        ! ONLY on the DCE side (clock symbol on cable)
  bandwidth 64                            ! kbps - used by OSPF/EIGRP metric
  no shutdown
  exit
!
 interface loopback 0                     ! virtual, always up - good for router-id
  ip address 1.1.1.1 255.255.255.255
  exit

--- Serial encapsulation ---
 interface s0/0/0
  encapsulation hdlc                      ! default (Cisco HDLC)
  encapsulation ppp
  ppp authentication chap                 ! or pap
 username R2 password cisco               ! peer hostname + same password on both routers

--- Verification ---
show ip interface brief                   ! status / protocol / IP of every interface
show interfaces g0/0                      ! errors, MAC, bandwidth, duplex
show interfaces s0/0/0                    ! encapsulation
show controllers s0/0/0                   ! DCE or DTE cable + clock rate
show ip route                             ! routing table (C = connected, L = local)
show protocols
show arp

Interface status meanings:
 up / up                      working
 administratively down / down -> no shutdown
 up / down                    Layer 2 problem: clock rate, encapsulation mismatch, keepalives
 down / down                  cable / physical problem or other side shut
)~"},

{"Switch basics (management SVI, ports, MAC table)", R"~(
enable
configure terminal
 hostname S1
 interface vlan 1                         ! (better: a dedicated management VLAN, e.g. vlan 99)
  ip address 192.168.1.2 255.255.255.0
  no shutdown
  exit
 ip default-gateway 192.168.1.1          ! so the switch can be managed from other networks
!
 interface f0/1
  description to PC1
  speed 100                               ! 10 | 100 | auto
  duplex full                             ! half | full | auto
  mdix auto
  exit
!
 interface range f0/1 - 24                ! configure many ports at once
 interface range f0/1 - 5 , g0/1 - 2
!
 mac address-table static 0011.2233.4455 vlan 1 interface f0/3

--- Verification ---
show interfaces status
show interfaces f0/1
show mac address-table
show mac address-table dynamic
clear mac address-table dynamic
show ip interface brief
show vlan brief
show version
)~"},

{"VLANs, access ports, trunks, DTP, VTP, voice VLAN", R"~(
--- Create VLANs ---
configure terminal
 vlan 10
  name SALES
 vlan 20
  name HR
 vlan 99
  name MANAGEMENT
 vlan 999
  name NATIVE
 exit

--- Assign access ports ---
 interface f0/1
  switchport mode access
  switchport access vlan 10
 interface range f0/11 - 20
  switchport mode access
  switchport access vlan 20

--- Voice VLAN (IP phone + PC on same port) ---
 interface f0/5
  switchport mode access
  switchport access vlan 10               ! data
  mls qos trust cos
  switchport voice vlan 150               ! voice

--- Trunk (carries many VLANs, 802.1Q tagging) ---
 interface g0/1
  switchport trunk encapsulation dot1q    ! ONLY on L3 switches (3560/3650) - not on 2960
  switchport mode trunk
  switchport trunk native vlan 999        ! must match on both ends
  switchport trunk allowed vlan 10,20,99,999
  switchport trunk allowed vlan add 30
  switchport trunk allowed vlan remove 30
  switchport nonegotiate                  ! disable DTP (security)

--- DTP modes ---
 switchport mode access | trunk | dynamic auto | dynamic desirable
   auto + auto = ACCESS      auto + desirable = TRUNK     desirable + desirable = TRUNK
   trunk + auto/desirable = TRUNK          access + trunk = misconfiguration

--- Management SVI on a VLAN ---
 interface vlan 99
  ip address 192.168.99.2 255.255.255.0
  no shutdown
 ip default-gateway 192.168.99.1

--- Delete ---
 no vlan 10                               ! ports in VLAN 10 become inactive -> reassign them
 delete flash:vlan.dat                    ! delete all VLANs (then reload)

--- VTP ---
 vtp domain CCNA
 vtp mode server | client | transparent
 vtp password cisco
 vtp version 2

--- Verification ---
show vlan brief
show vlan id 10
show interfaces trunk
show interfaces f0/1 switchport
show vtp status
)~"},

{"Inter-VLAN routing (Router-on-a-Stick & Layer 3 switch)", R"~(
=== Method 1: Router-on-a-Stick (ROAS) ===
Switch:
 interface g0/1                           ! port to the router
  switchport mode trunk
Router:
 interface g0/0
  no shutdown                             ! physical interface: no IP, just up
 interface g0/0.10
  encapsulation dot1Q 10
  ip address 192.168.10.1 255.255.255.0
 interface g0/0.20
  encapsulation dot1Q 20
  ip address 192.168.20.1 255.255.255.0
 interface g0/0.99
  encapsulation dot1Q 99 native           ! native VLAN subinterface (if needed)
  ip address 192.168.99.1 255.255.255.0
PCs: default gateway = subinterface IP of their VLAN.
Verify: show ip interface brief, show ip route, show vlans (router), show interfaces trunk (switch)

=== Method 2: Layer 3 switch (SVI) - e.g. 3560 / 3650 ===
 ip routing                               ! ENABLE routing on the L3 switch!
 vlan 10
 vlan 20
 interface vlan 10
  ip address 192.168.10.1 255.255.255.0
  no shutdown
 interface vlan 20
  ip address 192.168.20.1 255.255.255.0
  no shutdown
! routed port toward the router / internet
 interface g0/1
  no switchport
  ip address 10.0.0.1 255.255.255.252
 ip route 0.0.0.0 0.0.0.0 10.0.0.2
! trunks to access switches
 interface g0/2
  switchport trunk encapsulation dot1q
  switchport mode trunk

=== Legacy method ===
One router physical interface per VLAN (each connected to an access port).
)~"},

{"Spanning Tree (STP / RSTP / PortFast / BPDU Guard)", R"~(
 spanning-tree mode pvst                  ! default (PVST+)
 spanning-tree mode rapid-pvst            ! RSTP per VLAN - faster convergence

--- Root bridge control ---
 spanning-tree vlan 10 root primary       ! sets priority to 24576 (or lower)
 spanning-tree vlan 20 root secondary     ! 28672
 spanning-tree vlan 10 priority 4096      ! manual (multiples of 4096)

--- Port tuning ---
 interface f0/2
  spanning-tree vlan 10 cost 19
  spanning-tree vlan 10 port-priority 64  ! multiples of 16 (default 128)

--- Edge ports (PCs, printers, servers) ---
 interface range f0/1 - 20
  spanning-tree portfast                  ! go to forwarding immediately
  spanning-tree bpduguard enable          ! err-disable the port if a BPDU arrives
 spanning-tree portfast default           ! global: all access ports
 spanning-tree portfast bpduguard default

--- Root guard (protect root position) ---
 interface g0/2
  spanning-tree guard root

--- Recover err-disabled port ---
 interface f0/1
  shutdown
  no shutdown
 errdisable recovery cause bpduguard
 errdisable recovery interval 300

--- Verification ---
show spanning-tree
show spanning-tree vlan 10
show spanning-tree summary
show spanning-tree interface f0/1 detail
)~"},

{"EtherChannel (LACP / PAgP / static)", R"~(
Rules: same speed, duplex, mode (access/trunk), allowed VLANs, native VLAN on all member ports.

 interface range g0/1 - 2
  shutdown
  channel-group 1 mode active             ! LACP  (active / passive)
!  channel-group 1 mode desirable         ! PAgP  (desirable / auto)  - Cisco only
!  channel-group 1 mode on                ! static, no negotiation
  no shutdown
 interface port-channel 1
  switchport mode trunk
  switchport trunk allowed vlan 10,20,99
 port-channel load-balance src-dst-ip

Working combinations:
 LACP : active+active, active+passive          (passive+passive = NO)
 PAgP : desirable+desirable, desirable+auto    (auto+auto = NO)
 on   : on+on only

--- Layer 3 EtherChannel (L3 switch) ---
 interface range g0/1 - 2
  no switchport
  channel-group 2 mode active
 interface port-channel 2
  no switchport
  ip address 10.1.1.1 255.255.255.252

--- Verification ---
show etherchannel summary                 ! SU = L2 in use, RU = L3 in use, P = bundled
show etherchannel port-channel
show interfaces port-channel 1
show lacp neighbor       show pagp neighbor
)~"},

{"Switch security (port security, DHCP snooping, DAI, unused ports)", R"~(
--- Port Security ---
 interface f0/1
  switchport mode access                  ! port security needs access (or trunk) mode set
  switchport port-security
  switchport port-security maximum 2
  switchport port-security mac-address sticky        ! learn & save MACs dynamically
  switchport port-security mac-address 0011.2233.4455 ! or static
  switchport port-security violation shutdown        ! shutdown | restrict | protect
  switchport port-security aging time 10
 Violation modes:
  protect  = drop traffic, no log, no counter
  restrict = drop traffic, log + increase violation counter
  shutdown = err-disable port (default), log + counter
 Recover: shutdown  then  no shutdown
Verify: show port-security
        show port-security interface f0/1
        show port-security address

--- Secure unused ports ---
 interface range f0/20 - 24
  switchport mode access
  switchport access vlan 999              ! unused "black hole" VLAN
  shutdown

--- Mitigate VLAN hopping ---
 switchport mode access / switchport mode trunk + switchport nonegotiate
 switchport trunk native vlan 999         ! native VLAN not used by any user

--- DHCP Snooping (stops rogue DHCP servers & starvation) ---
 ip dhcp snooping
 ip dhcp snooping vlan 10,20
 no ip dhcp snooping information option
 interface g0/1                           ! uplink toward the real DHCP server
  ip dhcp snooping trust
 interface range f0/1 - 24
  ip dhcp snooping limit rate 6
Verify: show ip dhcp snooping    show ip dhcp snooping binding

--- Dynamic ARP Inspection (stops ARP spoofing - uses snooping table) ---
 ip arp inspection vlan 10,20
 ip arp inspection validate src-mac dst-mac ip
 interface g0/1
  ip arp inspection trust
Verify: show ip arp inspection
(Note: some advanced features have limited support in Packet Tracer.)
)~"},

{"Static & default routing (IPv4 + IPv6)", R"~(
 ip route <destination-network> <mask> <next-hop | exit-interface> [AD]

 ip route 192.168.2.0 255.255.255.0 10.0.0.2           ! next-hop static route
 ip route 192.168.2.0 255.255.255.0 s0/0/0             ! directly-attached (exit interface)
 ip route 192.168.2.0 255.255.255.0 g0/1 10.0.0.2      ! fully specified (best on Ethernet)
 ip route 0.0.0.0 0.0.0.0 10.0.0.2                     ! DEFAULT route (gateway of last resort)
 ip route 0.0.0.0 0.0.0.0 s0/0/1                       ! default via exit interface
 ip route 192.168.2.0 255.255.255.0 10.0.1.2 5         ! FLOATING static (backup, AD 5)
 ip route 172.16.0.0 255.255.252.0 10.0.0.2            ! SUMMARY route (172.16.0-3.0/24)
 ip route 192.168.5.10 255.255.255.255 10.0.0.2        ! host route
 no ip route 192.168.2.0 255.255.255.0 10.0.0.2        ! delete

--- IPv6 static ---
 ipv6 unicast-routing
 ipv6 route 2001:db8:2::/64 2001:db8:12::2             ! next-hop
 ipv6 route 2001:db8:2::/64 s0/0/0                     ! exit interface
 ipv6 route 2001:db8:2::/64 g0/1 fe80::2               ! link-local next-hop needs interface
 ipv6 route ::/0 2001:db8:12::2                        ! IPv6 default route

--- Verification ---
show ip route
show ip route static
show ip route 192.168.2.0
show ipv6 route
ping 192.168.2.1        traceroute 192.168.2.1
)~"},

{"RIP v2 / RIPng", R"~(
 router rip
  version 2
  no auto-summary                         ! needed for discontiguous networks
  network 192.168.1.0                     ! classful network of each connected interface
  network 10.0.0.0
  passive-interface g0/0                  ! no RIP updates toward LAN
  default-information originate           ! advertise the default route
  timers basic 30 180 180 240             ! update invalid holddown flush (defaults)

--- RIPng (IPv6) ---
 ipv6 unicast-routing
 ipv6 router rip RIPNG
 interface g0/0
  ipv6 rip RIPNG enable
 interface s0/0/0
  ipv6 rip RIPNG enable

--- Verification ---
show ip protocols
show ip route rip
show ip rip database
debug ip rip            (undebug all  to stop)
)~"},

{"OSPFv2 & OSPFv3", R"~(
--- OSPFv2 (network command method) ---
 router ospf 1                            ! process ID is local (does not need to match)
  router-id 1.1.1.1
  network 192.168.1.0 0.0.0.255 area 0    ! WILDCARD mask, area must match neighbor
  network 10.0.0.0 0.0.0.3 area 0
  passive-interface g0/0                  ! no hellos to LAN
  passive-interface default               ! (then: no passive-interface s0/0/0)
  default-information originate           ! share the default route
  auto-cost reference-bandwidth 1000      ! for Gigabit links (set on all routers)
 clear ip ospf process                    ! needed after changing router-id

--- OSPFv2 (interface method) ---
 interface g0/0
  ip ospf 1 area 0
  ip ospf cost 10
  ip ospf priority 255                    ! DR election (0 = never DR/BDR)
  ip ospf hello-interval 5
  ip ospf dead-interval 20                ! must match neighbor
  ip ospf network point-to-point          ! no DR/BDR on this link
  bandwidth 100000

--- Multi-area (ABR) ---
 router ospf 1
  network 10.0.0.0 0.0.0.3 area 0
  network 172.16.1.0 0.0.0.255 area 1
  area 1 range 172.16.0.0 255.255.252.0   ! summarize area 1 on the ABR

--- MD5 authentication ---
 interface s0/0/0
  ip ospf authentication message-digest
  ip ospf message-digest-key 1 md5 cisco123

--- OSPFv3 (IPv6) ---
 ipv6 unicast-routing
 ipv6 router ospf 10
  router-id 1.1.1.1                       ! required if no IPv4 address exists
 interface g0/0
  ipv6 ospf 10 area 0
 interface s0/0/0
  ipv6 ospf 10 area 0

--- Verification ---
show ip ospf neighbor                     ! state should be FULL (or 2WAY between DROTHERs)
show ip ospf interface brief
show ip ospf interface g0/0               ! DR/BDR, cost, timers
show ip ospf                              ! router-id, areas, SPF runs
show ip ospf database
show ip route ospf                        ! O, O IA, O E2
show ip protocols
show ipv6 ospf neighbor       show ipv6 route ospf
)~"},

{"EIGRP (IPv4 & IPv6)", R"~(
 router eigrp 100                         ! AS number MUST match on all neighbors
  eigrp router-id 1.1.1.1
  network 192.168.1.0 0.0.0.255
  network 10.0.0.0 0.0.0.3
  no auto-summary
  passive-interface g0/0
  variance 2                              ! unequal-cost load balancing
  redistribute static                     ! (e.g. to share a default static route)
 interface s0/0/0
  bandwidth 1544                          ! affects metric
  delay 2000
  ip summary-address eigrp 100 172.16.0.0 255.255.252.0
  ip hello-interval eigrp 100 5
  ip hold-time eigrp 100 15

--- EIGRP for IPv6 ---
 ipv6 unicast-routing
 ipv6 router eigrp 100
  eigrp router-id 1.1.1.1
  no shutdown
 interface g0/0
  ipv6 eigrp 100

--- Verification ---
show ip eigrp neighbors
show ip eigrp topology                    ! successors & feasible successors
show ip eigrp interfaces
show ip route eigrp                       ! D = internal, D EX = external
show ip protocols
show ipv6 eigrp neighbors
)~"},

{"DHCP (server, relay, client, DHCPv6)", R"~(
--- Router as DHCPv4 server ---
 ip dhcp excluded-address 192.168.10.1 192.168.10.10   ! reserved (gateway, servers...)
 ip dhcp pool VLAN10
  network 192.168.10.0 255.255.255.0
  default-router 192.168.10.1
  dns-server 8.8.8.8
  domain-name ccna.local
  lease 7                                 ! days (not supported in every PT version)

--- DHCP relay (server is on another network) ---
 interface g0/0.10                        ! interface facing the clients
  ip helper-address 192.168.100.10        ! IP of the DHCP server

--- Router interface as DHCP client (e.g. from ISP) ---
 interface g0/1
  ip address dhcp
  no shutdown

--- Server-PT as DHCP server (Packet Tracer GUI) ---
 Server > Services > DHCP > Service On > pool name, default gateway, DNS,
 start IP, mask, max users > Add/Save.  (Each remote pool needs ip helper-address on router.)

--- PC ---
 Desktop > IP Configuration > DHCP
 Command prompt:  ipconfig /all    ipconfig /release    ipconfig /renew

--- DHCPv6 ---
 ipv6 unicast-routing                     ! routers send RA -> SLAAC by default
 ! Stateless DHCPv6 (address by SLAAC, DNS by DHCPv6)
 ipv6 dhcp pool STATELESS
  dns-server 2001:db8::8
  domain-name ccna.local
 interface g0/0
  ipv6 nd other-config-flag               ! O flag = 1
  ipv6 dhcp server STATELESS
 ! Stateful DHCPv6 (address by DHCPv6)
 ipv6 dhcp pool STATEFUL
  address prefix 2001:db8:1::/64
  dns-server 2001:db8::8
 interface g0/0
  ipv6 nd managed-config-flag             ! M flag = 1
  ipv6 nd prefix default no-autoconfig
  ipv6 dhcp server STATEFUL

--- Verification ---
show ip dhcp binding
show ip dhcp pool
show ip dhcp conflict
show ip dhcp server statistics
clear ip dhcp binding *
show ipv6 dhcp pool       show ipv6 dhcp binding
)~"},

{"NAT (static, dynamic, PAT / overload, port forwarding)", R"~(
Step 1 - mark inside/outside interfaces (ALWAYS):
 interface g0/0
  ip nat inside                           ! LAN side
 interface s0/0/0
  ip nat outside                          ! ISP / Internet side

--- Static NAT (one-to-one, e.g. a web server) ---
 ip nat inside source static 192.168.1.10 209.165.200.226

--- Dynamic NAT (pool of public IPs) ---
 access-list 1 permit 192.168.1.0 0.0.0.255
 ip nat pool PUBLIC 209.165.200.226 209.165.200.240 netmask 255.255.255.224
 ip nat inside source list 1 pool PUBLIC

--- PAT with a pool ---
 ip nat inside source list 1 pool PUBLIC overload

--- PAT using the outside interface IP (most common) ---
 access-list 1 permit 192.168.0.0 0.0.255.255
 ip nat inside source list 1 interface s0/0/0 overload

--- Port forwarding (static PAT) ---
 ip nat inside source static tcp 192.168.1.10 80 209.165.200.226 80

--- Verification / troubleshooting ---
show ip nat translations
show ip nat statistics
clear ip nat translation *
clear ip nat statistics
debug ip nat
Tip: generate traffic first (ping / web browser) then check translations.
)~"},

{"ACLs (standard, extended, named, VTY, IPv6)", R"~(
Rules: processed top-down, first match wins, IMPLICIT "deny any" at the end.
       One ACL per interface, per direction, per protocol.
       Standard ACL -> place close to DESTINATION.  Extended -> close to SOURCE.
       Wildcard = 255.255.255.255 - subnet mask   (host x = x 0.0.0.0, any = 0.0.0.0 255.255.255.255)

--- Standard numbered (1-99, 1300-1999) - source IP only ---
 access-list 10 remark Block host 20.5
 access-list 10 deny host 192.168.20.5
 access-list 10 permit 192.168.10.0 0.0.0.255
 access-list 10 permit any
 interface g0/1
  ip access-group 10 out

--- Extended numbered (100-199, 2000-2699) - src, dst, protocol, port ---
 access-list 100 deny tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 80
 access-list 100 deny icmp any any echo
 access-list 100 permit ip any any
 interface g0/0
  ip access-group 100 in
 Operators: eq, neq, lt, gt, range 20 21   Keywords: www(80) ftp(21) telnet(23) domain(53)

--- Named ACLs ---
 ip access-list standard NO-HR
  deny 192.168.20.0 0.0.0.255
  permit any
 ip access-list extended WEB-ONLY
  permit tcp 192.168.10.0 0.0.0.255 any eq www
  permit tcp 192.168.10.0 0.0.0.255 any eq 443
  permit udp 192.168.10.0 0.0.0.255 any eq domain
  deny ip any any
 interface g0/0
  ip access-group WEB-ONLY in

--- Edit with sequence numbers ---
 ip access-list extended WEB-ONLY
  no 20
  15 permit tcp any any eq 22

--- Allow return traffic only ---
 access-list 110 permit tcp any 192.168.10.0 0.0.0.255 established

--- Restrict Telnet/SSH (VTY) ---
 access-list 5 permit host 192.168.1.100
 line vty 0 4
  access-class 5 in

--- IPv6 ACL (always named) ---
 ipv6 access-list BLOCK-WEB
  deny tcp any 2001:db8:3::/64 eq www
  permit ipv6 any any
 interface g0/0
  ipv6 traffic-filter BLOCK-WEB in

--- Verification ---
show access-lists
show ip access-lists WEB-ONLY
show ip interface g0/0 | include access list
clear access-list counters
show ipv6 access-list
)~"},

{"HSRP (First Hop Redundancy)", R"~(
R1 (Active):
 interface g0/1
  ip address 192.168.1.2 255.255.255.0
  standby version 2
  standby 1 ip 192.168.1.254              ! virtual gateway IP
  standby 1 priority 150                  ! higher = active (default 100)
  standby 1 preempt                       ! take back active role when it returns
  standby 1 track g0/0 60                 ! lower priority if WAN link fails
R2 (Standby):
 interface g0/1
  ip address 192.168.1.3 255.255.255.0
  standby version 2
  standby 1 ip 192.168.1.254
  standby 1 preempt
PCs: default gateway = 192.168.1.254 (virtual IP)

Verify: show standby       show standby brief
)~"},

{"Wireless (AccessPoint-PT, WRT300N, WLC + LAP, laptops)", R"~(
=== AccessPoint-PT (Packet Tracer, GUI) ===
 Click the AP > Config tab > Port 1:
   SSID ............: CCNA-WIFI
   Channel .........: 1, 6 or 11 (non-overlapping 2.4 GHz)
   Authentication ..: WPA2-PSK
   PSK Pass Phrase .: Cisco12345 (min 8 chars)
   Encryption ......: AES
 Port 0 (Ethernet) connects to the switch (access port in the users' VLAN).
 The AP is Layer 2 only - DHCP comes from the router/server.

=== Add a wireless card to PC / Laptop ===
 Physical tab > power OFF > drag out the Ethernet module (e.g. PT-LAPTOP-NM-1CFE)
 > drag in WPC300N (or PT-LAPTOP-NM-1W) > power ON
 Then: Config tab > Wireless0 > SSID, WPA2-PSK, passphrase, AES > IP: DHCP
 or   : Desktop > PC Wireless > Connect > select SSID > enter key > Connect

=== WRT300N / Home Router (GUI tab) ===
 Setup > Basic Setup:
   Internet Connection type: DHCP or Static IP (WAN from ISP)
   Router IP: 192.168.0.1 / 255.255.255.0
   DHCP Server: Enabled, start IP 192.168.0.100, max users 50 > Save Settings
 Wireless > Basic Wireless Settings: Network Mode, SSID, Channel, SSID Broadcast > Save
 Wireless > Wireless Security: WPA2 Personal, AES, Passphrase > Save
 Administration > Management: change router password (default admin/admin) > Save
 (Optional) Wireless > MAC filter, disable SSID broadcast.

=== WLC-2504 + Lightweight APs (LAP-PT / 3702i) ===
 1. WLC Config tab > set management IP, mask, gateway (or use CLI/Web).
 2. LAPs get an IP by DHCP and join the WLC with CAPWAP (put them in the
    WLC management subnet, or use DHCP option 43 with the WLC IP).
 3. From a PC browser: http(s)://<WLC-IP>  > login
 4. WLANs > Create New > Profile name + SSID + ID > Apply
    Security > Layer 2: WPA2 + AES + PSK (or 802.1X with RADIUS) > Apply > Enable
 5. Optional: Controller > Interfaces > New dynamic interface per VLAN
              Security > AAA > RADIUS > add server IP + shared secret
 Switch port to WLC: trunk.   Switch port to LAP: access (FlexConnect: trunk).

=== Autonomous Cisco AP (real IOS CLI - reference, limited in PT) ===
 dot11 ssid CCNA-WIFI
  authentication open
  authentication key-management wpa version 2
  wpa-psk ascii 0 Cisco12345
  guest-mode                              ! broadcast SSID
 interface Dot11Radio0
  encryption mode ciphers aes-ccm
  ssid CCNA-WIFI
  channel 6
  no shutdown
)~"},

{"IPv6 addressing", R"~(
 ipv6 unicast-routing                     ! router forwards IPv6 + sends RAs
 interface g0/0
  ipv6 address 2001:db8:acad:1::1/64      ! global unicast
  ipv6 address fe80::1 link-local         ! easy-to-read link-local
  no shutdown
 interface g0/1
  ipv6 address 2001:db8:acad:2::/64 eui-64   ! interface ID built from MAC
 interface s0/0/0
  ipv6 enable                             ! link-local only
  ipv6 address autoconfig                 ! SLAAC on a router interface

PC: Desktop > IP Configuration > IPv6: Automatic (SLAAC/DHCPv6) or Static
    gateway = router link-local (fe80::1) or global address

Verify:
show ipv6 interface brief
show ipv6 interface g0/0                  ! joined multicast groups (ff02::1, ff02::2...)
show ipv6 route
show ipv6 neighbors                       ! like ARP table
ping 2001:db8:acad:2::10
PC: ipconfig   /   ping -6 ...
)~"},

{"CDP, LLDP, NTP, Syslog, SNMP", R"~(
--- CDP (Cisco) ---
 cdp run                    /  no cdp run         ! global
 interface g0/0
  no cdp enable                                   ! per interface
 show cdp neighbors          show cdp neighbors detail (shows IP + IOS)
 show cdp interface

--- LLDP (standard) ---
 lldp run
 interface g0/0
  lldp transmit
  lldp receive
 show lldp neighbors         show lldp neighbors detail

--- NTP / clock ---
 clock set 10:00:00 8 Dec 2026            ! (privileged EXEC)
 clock timezone AST 3
 ntp server 192.168.1.5
 ntp master 3                             ! router acts as NTP server
 show clock      show ntp status      show ntp associations

--- Syslog ---
 service timestamps log datetime msec
 logging host 192.168.1.50                ! syslog server
 logging trap warnings                    ! level 0-4 sent
 show logging
 Levels: 0 emergencies 1 alerts 2 critical 3 errors 4 warnings
         5 notifications 6 informational 7 debugging

--- SNMP ---
 snmp-server community public RO
 snmp-server community private RW
 snmp-server location RIYADH-LAB
 snmp-server contact admin@ccna.local
 (PC > Desktop > MIB Browser to test in PT)
)~"},

{"Troubleshooting & show commands (router, switch, PC)", R"~(
--- Router / Switch ---
show ip interface brief         show interfaces            show running-config
show ip route                   show ip protocols          show arp
show mac address-table          show vlan brief            show interfaces trunk
show cdp neighbors              show version               show flash:
show spanning-tree              show etherchannel summary  show port-security
show ip nat translations        show access-lists          show ip dhcp binding
show ip ospf neighbor           show ip eigrp neighbors    show standby brief
ping <ip>     extended ping: ping (Enter) and answer prompts (source interface...)
traceroute <ip>
debug ip icmp | debug ip ospf adj | debug ip nat         undebug all
terminal monitor        (see debug/log output over SSH/Telnet)

--- PC (Command Prompt) ---
ipconfig  |  ipconfig /all  |  ipconfig /release  |  ipconfig /renew
ping 192.168.1.1     ping -t ...      tracert 8.8.8.8      arp -a
nslookup www.ccna.local     telnet 192.168.1.1     ssh -l admin 192.168.1.1
netstat

--- Packet Tracer tools ---
Simulation mode (Shift+S): watch packets step by step, filter by protocol.
Add Simple PDU (envelope icon): quick ping test between two devices.
Inspect tool (magnifier): view routing / ARP / MAC tables of a device.

--- Common problems checklist ---
[ ] Interface "administratively down"  -> no shutdown
[ ] Serial up/down                       -> clock rate on DCE, encapsulation match
[ ] Wrong IP / mask / default gateway on PC
[ ] PC in wrong VLAN / port not in access mode
[ ] Trunk not formed / VLAN not allowed / native VLAN mismatch
[ ] Missing route (and missing RETURN route!)
[ ] OSPF neighbor down: area, hello/dead, subnet/mask, authentication, duplicate
    router-id, passive-interface, MTU
[ ] EIGRP neighbor down: AS number, K values, subnet, passive-interface
[ ] ACL implicit deny blocking traffic / ACL on wrong interface or direction
[ ] NAT: inside/outside reversed, ACL doesn't match LAN, missing overload
[ ] DHCP: no ip helper-address, excluded range wrong, pool network wrong
[ ] Duplicate IP address / port-security err-disabled port
)~"},

{"COMPLETE LAB EXAMPLE (VLANs + ROAS + DHCP + OSPF + NAT + ACL + SSH)", R"~(
Topology:  PCs(VLAN10/20) -- S1 --(trunk g0/1)-- R1 g0/0 --s0/0/0-- ISP
           Networks: VLAN10 192.168.10.0/24, VLAN20 192.168.20.0/24,
           VLAN99 mgmt 192.168.99.0/24, WAN 209.165.200.224/30

=== S1 ===
enable
conf t
hostname S1
vlan 10
 name SALES
vlan 20
 name HR
vlan 99
 name MGMT
interface range f0/1 - 10
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
interface range f0/11 - 20
 switchport mode access
 switchport access vlan 20
 spanning-tree portfast
interface g0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20,99
interface vlan 99
 ip address 192.168.99.2 255.255.255.0
 no shutdown
ip default-gateway 192.168.99.1
end
wr

=== R1 ===
enable
conf t
hostname R1
interface g0/0
 no shutdown
interface g0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
 ip nat inside
interface g0/0.20
 encapsulation dot1Q 20
 ip address 192.168.20.1 255.255.255.0
 ip nat inside
interface g0/0.99
 encapsulation dot1Q 99
 ip address 192.168.99.1 255.255.255.0
interface s0/0/0
 ip address 209.165.200.226 255.255.255.252
 ip nat outside
 no shutdown
!
ip dhcp excluded-address 192.168.10.1 192.168.10.10
ip dhcp excluded-address 192.168.20.1 192.168.20.10
ip dhcp pool SALES
 network 192.168.10.0 255.255.255.0
 default-router 192.168.10.1
 dns-server 8.8.8.8
ip dhcp pool HR
 network 192.168.20.0 255.255.255.0
 default-router 192.168.20.1
 dns-server 8.8.8.8
!
ip route 0.0.0.0 0.0.0.0 209.165.200.225
access-list 1 permit 192.168.10.0 0.0.0.255
access-list 1 permit 192.168.20.0 0.0.0.255
ip nat inside source list 1 interface s0/0/0 overload
!
! HR cannot ping SALES (extended ACL near the source)
ip access-list extended HR-POLICY
 deny icmp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 echo
 permit ip any any
interface g0/0.20
 ip access-group HR-POLICY in
!
ip domain-name ccna.local
username admin privilege 15 secret Admin123
crypto key generate rsa general-keys modulus 1024
ip ssh version 2
line vty 0 4
 login local
 transport input ssh
!
router ospf 1          ! (if more internal routers exist)
 router-id 1.1.1.1
 network 192.168.10.0 0.0.0.255 area 0
 network 192.168.20.0 0.0.0.255 area 0
 passive-interface g0/0.10
 passive-interface g0/0.20
 default-information originate
end
wr

Test: PCs > ipconfig /renew  > ping 192.168.10.1  > ping ISP  > show ip nat translations
)~"},
    };
}

// ============================================================================
//  Content: Protocols & concepts
// ============================================================================
static vector<Topic> protocolTopics() {
    return {
{"OSI model & TCP/IP model", R"~(
Definition : Conceptual models that split network communication into layers so
             each layer has one job and vendors can interoperate.
OSI (7 layers)             PDU        Devices / examples
 7 Application             Data       HTTP, DNS, FTP, SMTP, SSH
 6 Presentation            Data       encryption, compression, JPEG, ASCII
 5 Session                 Data       session setup/teardown
 4 Transport               Segment    TCP, UDP  (ports)
 3 Network                 Packet     IP, ICMP, OSPF  - ROUTER, L3 switch
 2 Data Link               Frame      Ethernet, MAC, 802.1Q, PPP - SWITCH, AP
 1 Physical                Bits       cables, signals, hub, repeater
TCP/IP (4 layers): Application (5-7) | Transport (4) | Internet (3) | Network Access (1-2)
How it works: Encapsulation - each layer adds its header going down (data -> segment
             -> packet -> frame -> bits); de-encapsulation removes them going up.
Example    : Browsing a site: HTTP data + TCP header (dst port 443) + IP header
             (dst server IP) + Ethernet header (dst MAC = default gateway) -> bits.
Mnemonic   : "Please Do Not Throw Sausage Pizza Away" (layer 1 -> 7)
)~"},

{"Ethernet, MAC addresses, switching, cables", R"~(
Definition : Ethernet (IEEE 802.3) is the LAN technology at Layers 1-2. A MAC
             address is a 48-bit physical address (OUI 24 bits + vendor 24 bits),
             e.g. 0011.2233.4455. Broadcast MAC = FFFF.FFFF.FFFF.
How a switch works:
  1. LEARN   - records the SOURCE MAC + incoming port in the MAC address table
  2. FLOOD   - unknown destination / broadcast / multicast -> sent out all ports
               (except the incoming one, same VLAN)
  3. FORWARD - known destination MAC -> sent only out that port
  4. FILTER  - destination on the same incoming port -> dropped
Frame      : Preamble | Dst MAC | Src MAC | Type (0x0800 IPv4, 0x86DD IPv6) | Data | FCS
Domains    : Each switch port = 1 collision domain. Each VLAN / router interface =
             1 broadcast domain. Routers break broadcast domains.
Duplex     : Half = CSMA/CD (hubs). Full = send & receive together, no collisions.
Switching  : store-and-forward (checks FCS) vs cut-through (fast, no check).
Cables     : Straight-through: different devices (PC-switch, switch-router)
             Crossover: same devices (switch-switch, PC-PC, router-router, PC-router)
             Console (rollover): PC RS-232 -> device console port
             Serial DCE/DTE: router-router WAN (DCE side sets clock rate)
             Fiber: single-mode (long distance, laser) / multimode (shorter, LED)
Example    : PC1 sends to PC2 for first time -> switch learns PC1 MAC on f0/1, floods;
             PC2 replies -> switch learns PC2 on f0/2; afterwards traffic is unicast.
)~"},

{"IPv4 addressing & subnetting", R"~(
Definition : 32-bit logical Layer 3 address written as 4 octets (192.168.1.10).
             The subnet mask separates network bits from host bits.
Classes    : A 1-126 (/8)   B 128-191 (/16)   C 192-223 (/24)
             D 224-239 multicast   E 240-255 reserved   127.x loopback
Private    : 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918) - need NAT
Special    : 169.254.0.0/16 APIPA (no DHCP),  0.0.0.0 default route,
             255.255.255.255 limited broadcast
How subnetting works: borrow host bits for subnets.
             subnets = 2^borrowed     hosts = 2^hostbits - 2
             block size = 256 - mask octet; networks are multiples of the block.
Example    : 192.168.1.0/26 -> mask 255.255.255.192, block 64:
             .0/26 (.1-.62, bc .63)  .64/26  .128/26  .192/26  -> 62 hosts each
VLSM       : Different mask sizes inside one network, allocate biggest first.
             Example 192.168.1.0/24 for 100,50,20,2 hosts:
             /25 .0, /26 .128, /27 .192, /30 .224
Unicast / broadcast / multicast: one-to-one / one-to-all / one-to-group.
Use this program's Subnet & VLSM calculators to practice!
)~"},

{"IPv6 (addresses, EUI-64, SLAAC, NDP)", R"~(
Definition : 128-bit address in 8 hextets of hex (2001:0db8:0000:0001:0000:0000:0000:0010).
Shortening : 1) drop leading zeros in each hextet  2) replace ONE run of all-zero
             hextets with ::      -> 2001:db8:0:1::10
Types      : Global unicast 2000::/3 (public)    Link-local fe80::/10 (every interface)
             Unique local fc00::/7 (private)      Multicast ff00::/8 (no broadcast in IPv6)
             Loopback ::1    Unspecified ::     ff02::1 all nodes   ff02::2 all routers
Structure  : Global routing prefix (/48) + Subnet ID (16 bits) + Interface ID (/64)
EUI-64     : MAC 0011.2233.4455 -> split -> insert FFFE -> flip 7th bit:
             0211:22ff:fe33:4455
NDP (ICMPv6, replaces ARP):
             RS 133 (host asks for router)   RA 134 (router sends prefix + gateway)
             NS 135 / NA 136 (address resolution like ARP + DAD)   Redirect 137
How SLAAC works: host creates link-local -> DAD -> sends RS -> router sends RA with
             prefix /64 -> host builds its own global address (EUI-64 or random)
             -> default gateway = router link-local.
             RA flags: A=1 SLAAC, O=1 stateless DHCPv6 (DNS), M=1 stateful DHCPv6.
Example    : R1 g0/0 2001:db8:acad:1::1/64 + ipv6 unicast-routing -> PC on
             Automatic gets 2001:db8:acad:1:xxxx... and gateway fe80::1.
)~"},

{"TCP (Transmission Control Protocol)", R"~(
Layer      : 4 (Transport)        IP protocol number 6
Definition : Connection-oriented, reliable transport: guarantees delivery, order,
             and controls flow.
How it works:
  - 3-way handshake:  SYN  ->  SYN-ACK  ->  ACK      (connection established)
  - Sequence numbers order the segments; ACKs confirm received data.
  - Lost segments are retransmitted.
  - Windowing (sliding window) = flow control: receiver says how much it can take.
  - Termination: FIN -> ACK -> FIN -> ACK (4-way)
Header     : src port, dst port, seq #, ack #, flags (SYN ACK FIN RST PSH URG), window, checksum
Example    : Browser -> web server port 443: handshake, then HTTPS data.
Uses       : HTTP 80, HTTPS 443, FTP 20/21, SSH 22, Telnet 23, SMTP 25, POP3 110,
             IMAP 143, BGP 179, TACACS+ 49
)~"},

{"UDP (User Datagram Protocol)", R"~(
Layer      : 4 (Transport)        IP protocol number 17
Definition : Connectionless, best-effort transport with very small header (8 bytes).
             No handshake, no ACKs, no retransmission, no ordering.
How it works: Application data gets src/dst ports + length + checksum and is sent
             immediately. Reliability (if needed) is left to the application.
Example    : VoIP / video / online games (late data is useless, speed matters),
             a DNS query (one request, one reply).
Uses       : DNS 53, DHCP 67/68, TFTP 69, NTP 123, SNMP 161/162, Syslog 514,
             RIP 520, RADIUS 1812/1813, CAPWAP 5246/5247
TCP vs UDP : reliable/slow/connection  vs  fast/no guarantee/connectionless
Ports      : well-known 0-1023, registered 1024-49151, dynamic/ephemeral 49152-65535
)~"},

{"IP (Internet Protocol) & routing basics", R"~(
Layer      : 3 (Network)
Definition : Connectionless, best-effort protocol that addresses and routes packets
             between networks.
IPv4 header: version, header length, DSCP/ECN (QoS), total length, ID/flags/fragment,
             TTL (decremented by each router; 0 = drop + ICMP time exceeded),
             protocol (1 ICMP, 6 TCP, 17 UDP, 88 EIGRP, 89 OSPF), checksum, src IP, dst IP
How routing works:
  1. Router receives frame, removes L2 header, reads destination IP.
  2. Looks up the routing table using LONGEST PREFIX MATCH (most specific route wins).
  3. If several sources offer the same prefix, lowest Administrative Distance wins;
     inside one protocol the lowest metric wins.
  4. Decrements TTL, builds a NEW frame for the exit interface (new MACs) and sends.
  5. No match and no default route -> drop + ICMP unreachable.
Route codes: C connected  L local (/32)  S static  R RIP  O OSPF  O IA inter-area
             O E2 external  D EIGRP  D EX external EIGRP  B BGP  * candidate default
Example    : Routes 10.0.0.0/8 and 10.1.1.0/24 -> packet to 10.1.1.5 uses /24.
Admin Dist : Connected 0, Static 1, eBGP 20, EIGRP 90, OSPF 110, RIP 120,
             EIGRP external 170, iBGP 200, unusable 255
)~"},

{"ICMP (ping & traceroute)", R"~(
Layer      : 3 (carried in IP, protocol 1). ICMPv6 for IPv6.
Definition : Internet Control Message Protocol - error reporting and diagnostics.
How it works & messages:
   Type 8 Echo Request / Type 0 Echo Reply   -> ping
   Type 3 Destination Unreachable (net, host, port, protocol)
   Type 11 Time Exceeded (TTL reached 0)     -> used by traceroute
   Type 5 Redirect
Traceroute : sends packets with TTL=1, 2, 3...; each router that drops one replies
             "time exceeded" -> reveals every hop.
Ping output (IOS): ! success   . timeout   U unreachable
Example    : ping 192.168.2.10  -> "!!!!!" ; first ping often ".!!!!" because of ARP.
)~"},

{"ARP (Address Resolution Protocol)", R"~(
Layer      : between 2 and 3
Definition : Finds the MAC address that belongs to a known IPv4 address on the
             local network.
How it works:
  1. Host checks its ARP cache.
  2. If missing: ARP REQUEST broadcast (dst FFFF.FFFF.FFFF) "Who has 192.168.1.1?"
  3. Owner sends ARP REPLY unicast with its MAC.
  4. Both cache the mapping (temporarily).
  If destination is on ANOTHER network, the host ARPs for its DEFAULT GATEWAY MAC.
Related    : Gratuitous ARP (announce own IP/MAC), Proxy ARP, ARP spoofing attack
             (mitigated by Dynamic ARP Inspection).  IPv6 uses NDP instead.
Example    : PC 192.168.1.10 pings 8.8.8.8 -> ARP for 192.168.1.1 (gateway).
Commands   : PC: arp -a      Router/Switch: show arp / show ip arp
)~"},

{"DHCP (Dynamic Host Configuration Protocol)", R"~(
Layer      : 7, uses UDP 67 (server) and 68 (client)
Definition : Automatically gives hosts IP address, mask, default gateway, DNS, lease.
How it works - DORA:
  D  DISCOVER  client -> broadcast  "any DHCP server?"
  O  OFFER     server -> offers an IP
  R  REQUEST   client -> broadcast  "I accept this offer"
  A  ACK       server -> confirms; lease starts
  Renewal at 50% of lease (T1), rebinding at 87.5% (T2).
DHCP relay : Broadcasts don't cross routers -> "ip helper-address <server>" on the
             router interface facing clients forwards them as unicast.
Security   : DHCP starvation (fake requests exhaust pool) & rogue DHCP server
             -> mitigate with DHCP snooping + port security.
DHCPv6     : Stateless (SLAAC address + DHCPv6 options) or Stateful (DHCPv6 address).
             UDP 546 client / 547 server.
Example    : PC set to DHCP gets 192.168.10.11 /24, GW .1, DNS 8.8.8.8 from R1 pool.
No server  : Windows gives itself APIPA 169.254.x.x
)~"},

{"DNS (Domain Name System)", R"~(
Layer      : 7, UDP 53 (queries) / TCP 53 (zone transfers, large replies)
Definition : Translates names (www.example.com) to IP addresses (and back).
How it works: client asks its configured DNS server -> if not cached, recursive
             resolution: root server -> TLD (.com) server -> authoritative server
             -> answer cached by TTL.
Records    : A (IPv4)  AAAA (IPv6)  CNAME (alias)  MX (mail)  NS (name server)  PTR (reverse)
Example    : In PT: Server > Services > DNS > On > name www.ccna.local, type A,
             address 192.168.1.10 > Add; PC DNS = server IP; browse www.ccna.local.
Router     : ip name-server 8.8.8.8 ;  ip domain-lookup ;  no ip domain-lookup
)~"},

{"HTTP / HTTPS, FTP / TFTP, Email protocols", R"~(
HTTP  (TCP 80)  : HyperText Transfer Protocol - web pages, plain text.
                  Methods: GET, POST, PUT, DELETE. Status: 200 OK, 404 Not Found...
HTTPS (TCP 443) : HTTP encrypted with TLS (certificates). Used for secure sites and
                  device web GUIs / REST APIs.
FTP   (TCP 21 control, 20 data): file transfer with username/password (clear text).
                  PT: Server > Services > FTP; PC: ftp 192.168.1.10
TFTP  (UDP 69)  : Trivial FTP, no authentication - used to back up IOS & configs:
                  copy running-config tftp:
SMTP  (TCP 25)  : send email.   POP3 (TCP 110): download & delete.
IMAP  (TCP 143) : sync mail, keep it on server.
Example (PT)   : Server > Services > HTTP On, edit index.html; PC > Web Browser >
                  http://192.168.1.10
)~"},

{"Telnet & SSH (remote management)", R"~(
Telnet (TCP 23): remote CLI access, everything in CLEAR TEXT (passwords visible).
SSH    (TCP 22): Secure Shell - encrypted remote CLI with authentication.
How SSH works: client & server negotiate keys (RSA/Diffie-Hellman), build an
             encrypted tunnel, then the user authenticates (username/password or key).
Requirements on Cisco: hostname, ip domain-name, RSA keys (crypto key generate rsa),
             local user, line vty: login local + transport input ssh, ip ssh version 2.
Example    : PC> ssh -l admin 192.168.1.1  -> Password: -> R1#
)~"},

{"SNMP, Syslog, NTP", R"~(
SNMP (UDP 161 agent, 162 traps): Simple Network Management Protocol - an NMS reads
     (GET) or changes (SET) values stored in the device MIB; devices send TRAPs
     about events. v1/v2c use community strings (clear text); v3 adds
     authentication + encryption.
Syslog (UDP 514): devices send log messages to a central server.
     Severity 0-7: Emergency, Alert, Critical, Error, Warning, Notification,
     Informational, Debugging  ("Every Awesome Cisco Engineer Will Need Ice cream Daily")
NTP (UDP 123): Network Time Protocol - synchronizes clocks so logs/certificates have
     correct timestamps. Stratum = distance from the reference clock (lower = better).
Example    : logging host 192.168.1.50 + ntp server 192.168.1.5 -> all R1 logs arrive
             at the syslog server with the right time.
)~"},

{"VLAN & 802.1Q trunking", R"~(
Layer      : 2
Definition : A VLAN is a logical group of switch ports = a separate broadcast domain
             (usually one IP subnet per VLAN), independent of physical location.
Benefits   : security, smaller broadcast domains, better performance, easier management.
Types      : Default VLAN 1, data VLAN, voice VLAN, management VLAN, native VLAN,
             black-hole (unused) VLAN. Normal range 1-1005, extended 1006-4094.
Trunk      : a link carrying many VLANs. 802.1Q inserts a 4-byte TAG
             (TPID 0x8100 + PCP priority 3 bits + VLAN ID 12 bits) into the frame.
             Native VLAN frames are sent UNTAGGED (default VLAN 1) - must match both ends.
How it works: PC in VLAN 10 sends a frame -> access port associates it to VLAN 10 ->
             crossing a trunk it gets tag 10 -> other switch removes tag and delivers
             only to VLAN 10 ports. Different VLANs need a ROUTER (inter-VLAN routing).
Example    : SALES = VLAN 10 (192.168.10.0/24), HR = VLAN 20 (192.168.20.0/24).
)~"},

{"DTP & VTP", R"~(
DTP - Dynamic Trunking Protocol (Cisco):
  Definition : negotiates whether a link becomes a trunk.
  Modes      : access, trunk, dynamic desirable (actively asks), dynamic auto (waits).
               auto+auto = access! desirable+auto = trunk.
  Security   : attacker can fake DTP to become a trunk (VLAN hopping) ->
               use "switchport mode access" / "switchport nonegotiate".
VTP - VLAN Trunking Protocol (Cisco):
  Definition : distributes VLAN database (create/delete/rename) from server to clients
               over trunks within the same VTP domain.
  Modes      : Server (create, sends), Client (can't create, syncs),
               Transparent (local VLANs only, forwards advertisements).
  How it works: higher configuration revision number wins. DANGER: adding a switch
               with a higher revision can wipe VLANs -> reset revision (change domain
               name or set transparent) before connecting.
  Example    : vtp domain CCNA, S1 server, S2/S3 client -> VLANs made on S1 appear on all.
)~"},

{"STP / RSTP (Spanning Tree Protocol)", R"~(
Layer      : 2   Standards: 802.1D STP, 802.1w RSTP, Cisco PVST+ / Rapid PVST+
Definition : Prevents Layer 2 loops (broadcast storms, MAC table instability,
             duplicate frames) in redundant switch topologies by blocking ports.
How it works:
  1. Switches exchange BPDUs (every 2 s).
  2. ROOT BRIDGE = lowest Bridge ID (priority 32768 default + VLAN ID, then lowest MAC).
  3. Every non-root switch picks ONE ROOT PORT = lowest cost path to root
     (tie: lowest sender BID, then lowest sender port ID).
  4. Each segment gets one DESIGNATED PORT (lowest cost to root).
  5. All other ports become BLOCKING (alternate).
Port costs : 10 Mbps 100 | 100 Mbps 19 | 1 Gbps 4 | 10 Gbps 2
STP states : Blocking (max age 20s) -> Listening (15s) -> Learning (15s) -> Forwarding
             (+ Disabled). Convergence 30-50 seconds.
RSTP       : states Discarding, Learning, Forwarding; roles Root, Designated,
             Alternate, Backup; converges in about a second.
Features   : PortFast (edge ports skip states), BPDU Guard (err-disable if BPDU arrives),
             Root Guard, Loop Guard.
Example    : Triangle S1-S2-S3, S1 priority 4096 = root; S2 & S3 ports toward S1 = root
             ports; one port on the S2-S3 link is blocked -> no loop.
)~"},

{"EtherChannel (LACP / PAgP)", R"~(
Definition : Bundles 2-8 physical links into one logical link (Port-channel) for more
             bandwidth and redundancy; STP sees it as ONE link so nothing is blocked.
Protocols  : LACP - IEEE 802.3ad, open standard: active / passive
             PAgP - Cisco: desirable / auto
             Static "on": no negotiation
How it works: switches negotiate, check members have identical settings (speed, duplex,
             VLANs, mode), then traffic is load-balanced per flow (src/dst MAC or IP).
             If one link fails the others keep working.
Example    : two 1 Gbps links S1-S2 with "channel-group 1 mode active" -> Po1 = 2 Gbps.
)~"},

{"Inter-VLAN routing", R"~(
Definition : Routing traffic between different VLANs (different subnets).
Methods    : 1) Legacy: one router interface per VLAN (doesn't scale).
             2) Router-on-a-Stick: one trunk to the router, subinterfaces with
                "encapsulation dot1Q <vlan>" - one IP gateway per VLAN.
             3) Layer 3 switch: SVIs (interface vlan X) + "ip routing" - fastest, scalable.
How it works (ROAS): PC VLAN10 sends to VLAN20 -> frame tagged 10 to router g0/0.10 ->
             router routes -> sends out g0/0.20 tagged 20 -> switch delivers to VLAN20.
Example    : see "Inter-VLAN routing" in the commands menu.
)~"},

{"RIP (Routing Information Protocol)", R"~(
Type       : Distance-vector IGP.   AD 120.   Metric = HOP COUNT (max 15, 16 = unreachable)
Definition : Simple routing protocol that shares its full routing table with neighbors.
How it works: sends updates every 30 s (UDP 520); RIPv1 broadcast & classful,
             RIPv2 multicast 224.0.0.9, classless (sends masks), supports authentication.
             Loop prevention: split horizon, route poisoning, hold-down timers.
             Timers: update 30, invalid 180, holddown 180, flush 240.
RIPng      : IPv6 version, UDP 521, ff02::9.
Example    : R1-R2-R3 chain: R1 learns R3 LAN with metric 2 hops.
Limitation : slow convergence, hop count ignores bandwidth, small networks only.
)~"},

{"OSPF (Open Shortest Path First)", R"~(
Type       : Link-state IGP, open standard.  AD 110.  IP protocol 89.
Metric     : COST = reference bandwidth (100 Mbps) / interface bandwidth
             (FastEthernet 1, GigabitEthernet 1 unless reference changed, Serial 1.544M = 64)
Definition : Each router builds a full map (LSDB) of its area and runs Dijkstra's
             SPF algorithm to find the shortest path to every network.
How it works:
  1. HELLO packets (224.0.0.5) every 10 s (dead 40 s) discover neighbors.
     Must match: area, hello/dead timers, subnet/mask, authentication, MTU, stub flag.
  2. On multi-access (Ethernet) a DR and BDR are elected: highest interface priority
     (default 1, 0 = never), then highest Router ID. Others = DROTHER.
     DR/BDR listen on 224.0.0.6.
  3. Routers exchange DBD, LSR, LSU, LSAck to sync LSDBs.
  4. Neighbor states: Down -> Init -> 2-Way -> ExStart -> Exchange -> Loading -> FULL
  5. SPF calculates best routes -> routing table.
Router ID  : 1) router-id command  2) highest loopback IP  3) highest active interface IP
Packets    : 1 Hello, 2 DBD, 3 LSR, 4 LSU, 5 LSAck
Areas      : Area 0 = backbone. ABR connects areas, ASBR connects to other domains.
             Multi-area reduces LSDB size and SPF calculations.
LSA types  : 1 Router, 2 Network (DR), 3 Summary (ABR), 4 ASBR summary, 5 External
Example    : three routers in area 0; R1 has priority 255 on LAN -> DR; all routers
             reach FULL with DR/BDR; R1 learns R3 LAN as "O" route with cost 65.
OSPFv3     : IPv6 version, configured per interface (ipv6 ospf 10 area 0).
)~"},

{"EIGRP (Enhanced Interior Gateway Routing Protocol)", R"~(
Type       : Advanced distance-vector (hybrid), Cisco (now partially open).
             AD 90 internal, 170 external, 5 summary.  IP protocol 88.  Multicast 224.0.0.10
Metric     : composite - by default BANDWIDTH (slowest link) + DELAY (sum).  K1=K3=1.
Definition : Fast-converging protocol that uses the DUAL algorithm and keeps backup routes.
How it works:
  1. Hellos every 5 s (hold 15 s) form neighbors (AS number + K values + subnet must match).
  2. Full update once, then only partial, bounded updates (RTP - reliable transport).
  3. Tables: neighbor table, topology table, routing table.
  4. DUAL terms:
     FD (Feasible Distance)  = my total metric to the destination
     RD/AD (Reported Distance) = neighbor's metric to the destination
     SUCCESSOR = best path (goes to routing table)
     FEASIBLE SUCCESSOR = backup path that satisfies the feasibility condition
                          RD of backup < FD of successor -> loop-free, instant failover.
  5. Supports unequal-cost load balancing (variance).
Packets    : Hello, Update, Query, Reply, Acknowledgment
Example    : R1 has two paths to 10.3.3.0: via R2 FD 2170112 (successor) and via R3
             RD 2000000 < 2170112 -> R3 is a feasible successor; if R2 fails R1 switches
             immediately with no query.
)~"},

{"BGP (Border Gateway Protocol) - overview", R"~(
Type       : Path-vector EGP - the routing protocol of the Internet.  TCP 179.
AD         : eBGP 20, iBGP 200
Definition : Exchanges routes between Autonomous Systems (ISPs, large companies).
How it works: neighbors are configured manually and form a TCP session; best path is
             chosen by attributes (weight, local preference, AS-path length, MED...)
             instead of a simple metric; AS-path prevents loops.
Example    : Company AS 65001 dual-homed to ISP-A (AS 100) and ISP-B (AS 200).
CCNA level : know what it is, eBGP vs iBGP, AD values, TCP 179.
)~"},

{"FHRP - HSRP, VRRP, GLBP", R"~(
Definition : First Hop Redundancy Protocols give hosts a VIRTUAL default gateway
             shared by two or more routers, so the gateway survives a router failure.
HSRP (Cisco): Active + Standby routers. Virtual IP + virtual MAC
             (v1 0000.0c07.acXX, v2 0000.0c9f.fXXX). Priority default 100 (higher wins,
             then highest IP). Preempt is OFF by default. Hello 3 s / hold 10 s.
             Multicast 224.0.0.2 (v1), 224.0.0.102 (v2).
VRRP (open standard): Master + Backup, preempt ON by default, VIP can be a real IP.
GLBP (Cisco): one virtual IP, multiple virtual MACs -> real LOAD BALANCING
             (AVG + AVFs).
How it works: hosts use VIP as gateway; routers exchange hellos; if Active stops
             sending hellos, Standby takes over the VIP/MAC within seconds - hosts
             notice nothing.
Example    : R1 .2 priority 150, R2 .3 priority 100, VIP .254 -> R1 active.
)~"},

{"NAT / PAT (Network Address Translation)", R"~(
Definition : Translates private IPv4 addresses to public addresses (and back) at the
             network edge - saves public IPv4 space and hides internal addressing.
Terms      : Inside local   = private IP of the inside host      (192.168.1.10)
             Inside global  = public IP that represents it        (209.165.200.226)
             Outside global = real public IP of the outside host  (8.8.8.8)
             Outside local  = how the outside host appears inside (usually = outside global)
Types      : STATIC  - one-to-one permanent mapping (servers reachable from Internet)
             DYNAMIC - private IPs take free public IPs from a pool (first come)
             PAT / NAT overload - many private IPs share ONE public IP; each session is
                       identified by a unique source PORT number. Most common.
How PAT works: PC 192.168.1.10:1025 -> router replaces source with
             209.165.200.226:1025 (or a new port) and records it in the NAT table;
             reply comes to that port -> router translates back to the PC.
Pros/Cons  : + saves addresses, privacy  - breaks end-to-end, adds delay, some apps
             (IPsec, VoIP) suffer, harder troubleshooting.
Example    : 50 PCs in 192.168.1.0/24 browse the Internet using only s0/0/0's IP.
)~"},

{"ACL (Access Control Lists) & wildcard masks", R"~(
Definition : Ordered list of permit/deny statements (ACEs) used to filter traffic or
             identify traffic (for NAT, QoS, VTY access...).
How it works: packet is compared top-down; FIRST match is applied, rest ignored;
             no match -> implicit DENY ANY at the end. Applied per interface,
             per direction (in / out), per protocol.
Types      : Standard (1-99, 1300-1999): source IP only -> place near DESTINATION.
             Extended (100-199, 2000-2699): protocol, src/dst IP, ports -> near SOURCE.
             Named: standard or extended with a name, editable by sequence number.
Wildcard   : 0 = must match, 1 = ignore.  wildcard = 255.255.255.255 - mask
             192.168.10.0/24 -> 0.0.0.255    10.1.1.0/30 -> 0.0.0.3
             host 10.1.1.1 = 10.1.1.1 0.0.0.0    any = 0.0.0.0 255.255.255.255
Example    : Block HR (192.168.20.0/24) from the web server 192.168.30.10 only:
             access-list 110 deny tcp 192.168.20.0 0.0.0.255 host 192.168.30.10 eq 80
             access-list 110 permit ip any any   -> applied "in" on HR gateway interface.
)~"},

{"Wireless LAN (802.11, WLC, CAPWAP, security)", R"~(
Definition : WLAN = IEEE 802.11 (Wi-Fi). Uses radio, half-duplex, CSMA/CA (collision
             AVOIDANCE, with ACKs) instead of CSMA/CD.
Standards  : 802.11b 2.4 GHz 11 Mbps | 802.11a 5 GHz 54 | 802.11g 2.4 GHz 54
             802.11n (Wi-Fi 4) 2.4/5 GHz up to 600 Mbps, MIMO
             802.11ac (Wi-Fi 5) 5 GHz Gbps | 802.11ax (Wi-Fi 6/6E) 2.4/5/6 GHz
Channels   : 2.4 GHz non-overlapping 1, 6, 11. 5 GHz many non-overlapping channels.
Terms      : SSID = network name; BSS = one AP + clients (BSSID = AP MAC);
             ESS = several APs same SSID (roaming); IBSS = ad-hoc.
Architectures:
   Autonomous AP - configured one by one.
   Lightweight AP + WLC - "split-MAC": APs handle real-time radio, WLC handles
   management/security; tunnel = CAPWAP (UDP 5246 control, 5247 data).
   AP modes: Local, FlexConnect, Monitor, Sniffer, Bridge...
   Cloud-managed (e.g. Meraki).
Security   : Open | WEP (broken) | WPA (TKIP) | WPA2 (AES-CCMP) | WPA3 (SAE, GCMP)
             Personal = pre-shared key (PSK).  Enterprise = 802.1X + RADIUS server
             (each user own credentials).
How a client joins: probe -> authentication -> association -> (802.1X/4-way handshake)
             -> DHCP -> data.
Example    : AP SSID CCNA-WIFI, WPA2-PSK/AES; laptop with WPC300N connects and gets IP
             from router DHCP in VLAN 10.
)~"},

{"AAA, RADIUS, TACACS+, 802.1X", R"~(
AAA        : Authentication (who are you), Authorization (what can you do),
             Accounting (what did you do - logging).
RADIUS     : open standard, UDP 1812/1813 (auth/accounting), encrypts only the
             password, combines authentication + authorization. Used for network
             access (Wi-Fi, 802.1X, VPN).
TACACS+    : Cisco, TCP 49, encrypts the whole packet, separates A-A-A. Best for
             device administration (per-command authorization).
802.1X     : port-based access control. Roles: Supplicant (client) - Authenticator
             (switch/AP) - Authentication server (RADIUS). Port only opens after
             successful EAP authentication.
Example    : aaa new-model
             radius server RAD1 / address ipv4 192.168.1.20 auth-port 1812 / key secret
             aaa authentication login default group radius local
)~"},

{"Layer 2 attacks & mitigation (port security, snooping, DAI)", R"~(
Attack                         Mitigation
MAC flooding (CAM overflow)    Port security (max MACs, violation shutdown)
VLAN hopping (DTP / double     Access ports in access mode, disable DTP (nonegotiate),
 tagging)                      native VLAN unused, shut unused ports
DHCP starvation & spoofing     DHCP snooping (trusted ports) + port security
ARP spoofing / poisoning       Dynamic ARP Inspection (uses DHCP snooping table)
MAC/IP address spoofing        IP Source Guard
STP attack (fake root)         BPDU Guard, Root Guard
CDP/LLDP reconnaissance        Disable CDP/LLDP on edge ports
Brute-force passwords          enable secret, SSH, login block-for, AAA
Definitions:
  Port security - limits / learns allowed MAC addresses per port.
  DHCP snooping - only trusted ports may send DHCP server messages; builds a binding
                  table (MAC-IP-port-VLAN).
  DAI           - checks ARP packets on untrusted ports against that binding table.
Example    : PC with 3rd MAC on f0/1 (maximum 2, violation shutdown) -> port err-disabled.
)~"},

{"CDP & LLDP", R"~(
CDP  : Cisco Discovery Protocol, Layer 2, Cisco only. Sent every 60 s, hold 180 s.
       Shows neighbor device ID, local/remote interface, platform, IOS, IP address.
LLDP : Link Layer Discovery Protocol, IEEE 802.1AB, multi-vendor. Every 30 s, hold 120 s.
How it works: devices periodically multicast advertisements on each link; neighbors
       store them - great for drawing/verifying topology.
Security: reveals info -> disable on ports to untrusted users/Internet.
Example : R1# show cdp neighbors detail -> S1 on g0/0, port f0/24, IP 192.168.1.2.
)~"},

{"PPP & HDLC (serial WAN)", R"~(
HDLC : default encapsulation on Cisco serial interfaces (Cisco proprietary version).
PPP  : open standard point-to-point protocol.
How PPP works: LCP (Link Control Protocol) establishes and tests the link, negotiates
       options (authentication, compression, multilink); NCP (e.g. IPCP for IPv4)
       configures each Layer 3 protocol.
Authentication: PAP - 2-way, password in clear text.
                CHAP - 3-way challenge/response using MD5 hash, periodic, more secure.
Example : both routers: encapsulation ppp + ppp authentication chap +
          username <peer-hostname> password <same-password>.
)~"},

{"QoS (Quality of Service) - overview", R"~(
Definition : Prioritizing traffic so delay-sensitive traffic (voice/video) works well
             during congestion.
Problems   : bandwidth, delay (latency), jitter (variation of delay), packet loss.
             Voice target: < 150 ms delay, < 30 ms jitter, < 1% loss.
Tools      : Classification & marking (L2 CoS 3 bits in 802.1Q; L3 DSCP 6 bits:
             EF 46 for voice, AF classes, CS), Queuing (LLQ/CBWFQ), Policing (drop
             excess), Shaping (buffer excess), Congestion avoidance (WRED).
Trust boundary: where the network starts trusting markings (e.g. IP phone).
Example    : Voice VLAN marked EF, put in priority queue on WAN router.
)~"},

{"SDN, automation, REST APIs, JSON - overview", R"~(
Planes     : Data plane (forwarding packets), Control plane (routing protocols, STP,
             building tables), Management plane (SSH, SNMP, configuration).
SDN        : Software-Defined Networking - centralizes the control plane in a
             CONTROLLER (e.g. Cisco DNA Center, ACI APIC).
             Northbound API: controller <-> apps (REST).
             Southbound API: controller <-> devices (OpenFlow, NETCONF, RESTCONF, SNMP, CLI).
REST       : HTTP-based API. CRUD: POST (create), GET (read), PUT/PATCH (update),
             DELETE. Responses 200 OK, 201 Created, 400, 401, 403, 404, 500.
JSON       : data format:  {"hostname": "R1", "interfaces": ["g0/0", "g0/1"], "ospf": true}
Config mgmt: Ansible (agentless, push, YAML playbooks, SSH), Puppet (agent, pull),
             Chef (agent, pull, Ruby).
Benefits   : consistency, speed, fewer human errors, central policy.
)~"},

{"Network devices, topologies & architecture", R"~(
Devices    : Hub (L1, repeats to all) | Switch (L2, MAC) | Router (L3, IP, connects
             networks) | Multilayer switch (L2+L3) | AP (wireless to wired) |
             WLC (manages APs) | Firewall / NGFW (stateful filtering, IPS, app control)
             | IPS (inline, blocks attacks) | Server | Endpoint.
Topologies : Star, extended star, mesh (full / partial), ring, bus, hybrid.
Architectures: 2-tier collapsed core (Access + Distribution/Core),
             3-tier (Access - Distribution - Core), Spine-leaf (data centers),
             SOHO (small office/home), WAN, cloud (IaaS, PaaS, SaaS).
Example    : Campus: PCs -> access switches (VLANs, port security) -> distribution L3
             switches (inter-VLAN, HSRP) -> core (fast routing) -> router/firewall -> ISP.
)~"},

{"EXAM QUICK TABLES (ports, AD, timers, multicast)", R"~(
WELL-KNOWN PORTS
 FTP 20/21 TCP | SSH 22 TCP | Telnet 23 TCP | SMTP 25 TCP | DNS 53 TCP/UDP
 DHCP 67/68 UDP | TFTP 69 UDP | HTTP 80 TCP | POP3 110 TCP | NTP 123 UDP
 IMAP 143 TCP | SNMP 161/162 UDP | BGP 179 TCP | HTTPS 443 TCP | Syslog 514 UDP
 RIP 520 UDP | RIPng 521 UDP | RADIUS 1812/1813 UDP | TACACS+ 49 TCP | RDP 3389 TCP
 CAPWAP 5246/5247 UDP

ADMINISTRATIVE DISTANCE
 Connected 0 | Static 1 | EIGRP summary 5 | eBGP 20 | EIGRP 90 | OSPF 110 | IS-IS 115
 RIP 120 | EIGRP external 170 | iBGP 200 | Unknown 255

ROUTING PROTOCOLS
           Type            Metric            Hello/Dead     Multicast        Proto
 RIPv2     distance vector hop count (15)    30s updates    224.0.0.9        UDP 520
 OSPF      link state      cost              10/40 (bcast)  224.0.0.5 / .6   IP 89
 EIGRP     adv. dist. vec. bandwidth+delay   5/15           224.0.0.10       IP 88
 BGP       path vector     attributes        60/180         unicast          TCP 179

SWITCHING
 STP cost: 10M=100 100M=19 1G=4 10G=2 | Bridge priority default 32768 (steps 4096)
 STP timers: hello 2, max age 20, forward delay 15
 HSRP hello 3 / hold 10, default priority 100 | CDP 60/180 | LLDP 30/120
 VLAN ranges: normal 1-1005, extended 1006-4094 | 802.1Q tag = 4 bytes

IPv4 PRIVATE: 10/8  172.16/12  192.168/16  | APIPA 169.254/16 | loopback 127/8
IPv6: GUA 2000::/3 | link-local fe80::/10 | ULA fc00::/7 | multicast ff00::/8 | ::1
)~"},
    };
}


// #############################################################################
//  PART 3 - LEARNING CONTENT (quiz, flashcards, glossary, labs, plan, tips)
// #############################################################################
// content_learn.hpp - quiz bank, flashcards, glossary, labs, troubleshooting, study plan, tips
#include <string>
#include <vector>

// =====================================================================  MCQ
struct MCQ { int domain; const char* q; const char* opt[4]; int correct; const char* exp; };

static const char* DOMAINS[] = {
    "All domains", "1. Network Fundamentals", "2. Network Access", "3. IP Connectivity",
    "4. IP Services", "5. Security Fundamentals", "6. Automation & Programmability"};

static const std::vector<MCQ>& mcqBank() {
    static const std::vector<MCQ> b = {
// ---------------- 1 Network fundamentals
{1, "At which OSI layer does a router make its forwarding decisions?", {"Layer 1 - Physical", "Layer 2 - Data Link", "Layer 3 - Network", "Layer 4 - Transport"}, 2, "Routers forward packets based on the destination IP address, a Layer 3 function."},
{1, "What is the PDU name at the Transport layer?", {"Frame", "Packet", "Segment", "Bits"}, 2, "L4 = segment (TCP) / datagram (UDP), L3 = packet, L2 = frame, L1 = bits."},
{1, "Without auto-MDIX, which cable connects a PC directly to a router Ethernet port?", {"Straight-through", "Crossover", "Rollover (console)", "Serial DTE"}, 1, "PC and router are both 'host-like' (transmit on the same pins) so a crossover is required. Most modern ports have auto-MDIX."},
{1, "Which fiber type uses a laser light source and supports the longest distances?", {"Multimode fiber", "Single-mode fiber", "Coaxial cable", "Cat6 UTP"}, 1, "Single-mode fiber has a small core and uses lasers - kilometers of distance. Multimode uses LEDs/VCSELs for shorter runs."},
{1, "Which statement describes UDP?", {"Connection-oriented with a 3-way handshake", "Uses sequence numbers to reorder data", "Best-effort, connectionless, no acknowledgments", "Retransmits lost segments"}, 2, "UDP has an 8-byte header and no reliability features - fast and good for voice, video, DNS queries."},
{1, "What is the correct order of the TCP three-way handshake?", {"SYN, ACK, SYN-ACK", "SYN, SYN-ACK, ACK", "ACK, SYN, FIN", "SYN, FIN, ACK"}, 1, "Client SYN -> server SYN-ACK -> client ACK. Then the session is established."},
{1, "Which address is a private (RFC 1918) IPv4 address?", {"172.32.1.1", "192.169.1.1", "172.20.5.5", "11.0.0.1"}, 2, "Private ranges: 10.0.0.0/8, 172.16.0.0/12 (172.16-172.31), 192.168.0.0/16."},
{1, "How many usable host addresses does a /27 subnet provide?", {"14", "30", "32", "62"}, 1, "/27 leaves 5 host bits: 2^5 - 2 = 30."},
{1, "What is the broadcast address of host 10.1.1.70/26?", {"10.1.1.63", "10.1.1.127", "10.1.1.255", "10.1.1.95"}, 1, "/26 block size 64: subnets .0, .64, .128... 70 is in .64/26, broadcast = .127."},
{1, "Which IPv6 address type uses the prefix FE80::/10?", {"Global unicast", "Unique local", "Link-local", "Multicast"}, 2, "Every IPv6 interface automatically has a link-local FE80:: address; it never leaves the local link."},
{1, "Which is the correct shortened form of 2001:0db8:0000:0000:0001:0000:0000:0001?", {"2001:db8::1::1", "2001:db8::1:0:0:1", "2001:db8:1::1", "2001:0db8::0001:1"}, 1, ":: may be used only once. With two equal zero runs, RFC 5952 compresses the first one."},
{1, "Which Windows command shows IP, mask, gateway, DNS servers and MAC address?", {"ipconfig", "ipconfig /all", "netstat -r", "arp -a"}, 1, "ipconfig /all shows full details including the physical (MAC) address and DNS servers."},
{1, "Which device breaks up broadcast domains?", {"Hub", "Layer 2 switch", "Router", "Repeater"}, 2, "Routers do not forward broadcasts; each router interface is its own broadcast domain (VLANs also split them on switches)."},
{1, "A switch receives a frame for a destination MAC that is NOT in its MAC table. What does it do?", {"Drops the frame", "Floods it out all ports in the same VLAN except the incoming port", "Sends it back to the source", "Sends it to the default gateway"}, 1, "Unknown unicast is flooded; when the destination replies, the switch learns its port."},
{1, "Which 2.4 GHz Wi-Fi channels do not overlap?", {"1, 5, 9", "1, 6, 11", "2, 7, 12", "1, 4, 8, 11"}, 1, "In the 2.4 GHz band only 1, 6 and 11 are non-overlapping (in most regions)."},
{1, "In a spine-leaf data center architecture, which is true?", {"Leaf switches connect to each other in a ring", "Every leaf connects to every spine; leaves do not connect to each other", "Spines connect directly to servers", "There is only one spine switch"}, 1, "Any server is always the same number of hops (leaf-spine-leaf) from any other server."},
{1, "What is a Type 1 hypervisor?", {"An application running on top of Windows", "Software that runs directly on hardware (bare metal) to host VMs", "A container engine", "A virtual router"}, 1, "Type 1 (ESXi, Hyper-V, KVM) runs on bare metal; Type 2 (VirtualBox, Workstation) runs on a host OS."},
{1, "Late collisions and CRC errors on an interface most likely indicate:", {"A routing loop", "A duplex mismatch", "Wrong VLAN", "A missing default gateway"}, 1, "When one side is half and the other full duplex, the half-duplex side sees late collisions."},
// ---------------- 2 Network access
{2, "Which command assigns an access port to VLAN 10?", {"switchport trunk vlan 10", "vlan 10 access", "switchport access vlan 10", "encapsulation dot1q 10"}, 2, "Use 'switchport mode access' then 'switchport access vlan 10' on the interface."},
{2, "How are frames of the native VLAN sent across an 802.1Q trunk?", {"Tagged with VLAN 1", "Untagged", "Double-tagged", "Encrypted"}, 1, "Native VLAN traffic is untagged. The native VLAN must match on both trunk ends."},
{2, "Two connected switch ports are both set to 'dynamic auto'. What is the result?", {"Trunk", "Access link", "err-disabled", "EtherChannel"}, 1, "auto + auto = nobody initiates DTP negotiation, so the link stays an access port."},
{2, "Which protocol is the IEEE standard for negotiating EtherChannel?", {"PAgP", "LACP", "DTP", "VTP"}, 1, "LACP = IEEE 802.3ad (modes active/passive). PAgP is Cisco proprietary (desirable/auto)."},
{2, "Which LACP mode combination will NOT form an EtherChannel?", {"active - active", "active - passive", "passive - passive", "on - on (static)"}, 2, "Passive only responds; if both sides are passive no one starts negotiation."},
{2, "How is the STP root bridge elected?", {"Highest MAC address", "Lowest bridge ID (priority + MAC)", "Most ports", "Highest IP address"}, 1, "Lowest priority wins; if equal, lowest MAC address wins."},
{2, "What is the default STP bridge priority?", {"0", "4096", "32768", "65535"}, 2, "32768 (plus the VLAN ID with extended system ID, e.g. 32778 for VLAN 10)."},
{2, "In Rapid PVST+, which port role is a backup path toward the root bridge?", {"Designated", "Alternate", "Root", "Disabled"}, 1, "Alternate port = backup to the root port (discarding). Backup port = backup to a designated port on the same segment."},
{2, "Which feature makes an access port go to forwarding immediately?", {"BPDU Guard", "PortFast", "Root Guard", "UplinkFast"}, 1, "PortFast skips listening/learning. Combine it with BPDU Guard on edge ports."},
{2, "Which discovery protocol is an IEEE standard (802.1AB)?", {"CDP", "LLDP", "VTP", "DTP"}, 1, "LLDP is vendor-neutral; CDP is Cisco proprietary."},
{2, "Lightweight APs communicate with a WLC using which protocol?", {"LWAPP over TCP", "CAPWAP", "GRE", "IPsec"}, 1, "CAPWAP tunnels: UDP 5246 (control, encrypted) and 5247 (data)."},
{2, "Which AP mode lets a branch AP switch client traffic locally while managed by a remote WLC?", {"Local", "Monitor", "FlexConnect", "Sniffer"}, 2, "FlexConnect can switch traffic locally and keep working if the WAN link to the WLC fails."},
{2, "How is the switch port connected to a WLC usually configured?", {"Access port in VLAN 1", "Trunk (often a LAG/EtherChannel)", "Routed port", "Shutdown"}, 1, "The WLC carries multiple WLAN/VLANs, so the uplink is a trunk, commonly bundled as a LAG."},
{2, "Which management access method encrypts the CLI session?", {"Telnet", "HTTP", "SSH", "Console without password"}, 2, "SSH (TCP 22) encrypts everything. Telnet (23) and HTTP send clear text."},
{2, "What is the normal VLAN range?", {"1-1005", "1-4094", "1006-4094", "0-255"}, 0, "Normal range 1-1005 (1002-1005 reserved), extended range 1006-4094."},
{2, "Which command shows the trunk ports, native VLAN and allowed VLANs?", {"show vlan brief", "show interfaces trunk", "show ip interface brief", "show spanning-tree"}, 1, "show vlan brief lists access ports only; trunks appear in 'show interfaces trunk'."},
// ---------------- 3 IP connectivity
{3, "What is the default administrative distance of OSPF?", {"90", "100", "110", "120"}, 2, "Connected 0, static 1, EIGRP 90, OSPF 110, RIP 120."},
{3, "A router has 10.0.0.0/8 (OSPF), 10.1.0.0/16 (static) and 10.1.1.0/24 (EIGRP). Which route is used for 10.1.1.5?", {"10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "Default route"}, 2, "Longest prefix match is checked FIRST - the most specific route wins regardless of AD."},
{3, "The same prefix 192.168.5.0/24 is learned by EIGRP and OSPF. Which is installed?", {"OSPF", "EIGRP", "Both, load balanced", "Neither"}, 1, "Same prefix length -> lowest administrative distance wins: EIGRP 90 < OSPF 110."},
{3, "Which command configures an IPv4 default static route?", {"ip route 0.0.0.0 255.255.255.255 10.0.0.1", "ip default-network 10.0.0.1", "ip route 0.0.0.0 0.0.0.0 10.0.0.1", "ip route default 10.0.0.1"}, 2, "Network 0.0.0.0 with mask 0.0.0.0 matches every destination."},
{3, "What makes a static route a 'floating' static route?", {"It uses an exit interface", "Its AD is higher than the primary route", "It has a /32 mask", "It is learned from a neighbor"}, 1, "It stays out of the table until the primary (lower AD) route disappears."},
{3, "In 'show ip route', what does code L mean?", {"Learned via LLDP", "Local - the /32 address of the router's own interface", "Load-balanced route", "Link-state route"}, 1, "Each configured interface creates a C (connected network) and an L (/32 local host) route."},
{3, "No router-id is configured. The router has loopback 10.10.10.10 and interface 192.168.1.1. Which OSPF router ID is chosen?", {"192.168.1.1", "10.10.10.10", "0.0.0.0", "The lowest IP"}, 1, "Order: manual router-id > highest loopback IP > highest active physical interface IP."},
{3, "Which parameter must match for two OSPF routers to become neighbors?", {"Process ID", "Router ID", "Hello and dead timers", "Interface cost"}, 2, "Must match: area, hello/dead timers, subnet/mask, authentication, stub flag, MTU (for full adjacency). Process ID is local."},
{3, "Which OSPF neighbor state means the databases are synchronized?", {"2-Way", "ExStart", "Loading", "Full"}, 3, "FULL = adjacency complete. 2-WAY is normal between two DROTHERs."},
{3, "How is the OSPF DR elected on a multi-access segment?", {"Lowest router ID", "Highest interface priority, then highest router ID", "First router to boot always", "Lowest IP address"}, 1, "Priority (default 1, 0 = never DR) then highest RID. The election is not preemptive."},
{3, "With the default 100 Mbps reference bandwidth, what is the OSPF cost of a FastEthernet link?", {"1", "10", "19", "100"}, 0, "Cost = 100 Mbps / 100 Mbps = 1. GigabitEthernet is also 1 unless the reference bandwidth is raised."},
{3, "Which multicast address do all OSPF routers listen on?", {"224.0.0.5", "224.0.0.6", "224.0.0.9", "224.0.0.10"}, 0, "224.0.0.5 all OSPF routers, .6 DR/BDR, .9 RIPv2, .10 EIGRP."},
{3, "Which FHRP is Cisco proprietary and uses Active/Standby routers?", {"VRRP", "HSRP", "GLBP", "LACP"}, 1, "HSRP: Active forwards for the virtual IP, Standby takes over on failure."},
{3, "Which FHRP load-balances traffic using multiple virtual MAC addresses?", {"HSRP", "VRRP", "GLBP", "STP"}, 2, "GLBP's AVG answers ARP requests with different AVF virtual MACs."},
{3, "Which command creates an IPv6 default route?", {"ipv6 route 0::0/128 2001:db8::1", "ipv6 route ::/0 2001:db8::1", "ip route ::/0 2001:db8::1", "ipv6 default-gateway 2001:db8::1"}, 1, "::/0 is the IPv6 equivalent of 0.0.0.0/0. Remember 'ipv6 unicast-routing'."},
{3, "What does 'passive-interface g0/0' do under OSPF?", {"Shuts down g0/0", "Stops sending hellos on g0/0 but still advertises its network", "Removes g0/0 network from OSPF", "Makes g0/0 the DR"}, 1, "Used on LAN interfaces with no routers: no adjacency forms there but the subnet is still advertised."},
// ---------------- 4 IP services
{4, "In NAT terminology, the private IP of an inside host is called:", {"Inside global", "Inside local", "Outside local", "Outside global"}, 1, "Inside local = private address. Inside global = the public address representing it."},
{4, "Which NAT type lets many inside hosts share ONE public IP using port numbers?", {"Static NAT", "Dynamic NAT", "PAT (NAT overload)", "NAT64"}, 2, "PAT tracks unique source ports per session: 'ip nat inside source list 1 interface g0/1 overload'."},
{4, "Which command shows active NAT translations?", {"show nat", "show ip nat translations", "debug nat", "show ip route nat"}, 1, "Use 'show ip nat statistics' for counters and 'clear ip nat translation *' to clear."},
{4, "What is the correct DHCP message order?", {"Request, Offer, Discover, Ack", "Discover, Offer, Request, Ack", "Discover, Request, Offer, Ack", "Offer, Discover, Ack, Request"}, 1, "DORA: Discover, Offer, Request, Acknowledge."},
{4, "Which interface command forwards DHCP broadcasts to a DHCP server on another subnet?", {"ip dhcp relay", "ip helper-address <server-ip>", "ip forward-protocol dhcp", "dhcp server <ip>"}, 1, "Configure it on the router interface facing the CLIENTS."},
{4, "Which port does DNS use?", {"21", "53", "67", "123"}, 1, "UDP 53 for most queries, TCP 53 for zone transfers / large responses."},
{4, "Which SNMP message is sent by an agent without being requested?", {"Get", "Set", "Trap", "GetNext"}, 2, "Traps/informs are sent from the agent to the NMS (UDP 162)."},
{4, "Syslog severity level 4 is:", {"Error", "Warning", "Notification", "Critical"}, 1, "0 Emergency, 1 Alert, 2 Critical, 3 Error, 4 Warning, 5 Notification, 6 Informational, 7 Debugging."},
{4, "In NTP, a lower stratum number means:", {"Less accurate clock", "Closer to the authoritative time source", "More hops to the client", "The device is an NTP client only"}, 1, "Stratum 0 = reference clock (atomic/GPS), stratum 1 servers connect directly to it."},
{4, "Which file transfer protocol uses UDP 69 and has no authentication?", {"FTP", "SFTP", "TFTP", "SCP"}, 2, "TFTP is commonly used to back up IOS images and configurations."},
{4, "Which DSCP marking is recommended for voice traffic?", {"AF41", "CS1", "EF (46)", "Default (0)"}, 2, "Expedited Forwarding gives low delay/jitter; usually placed in a priority (LLQ) queue."},
{4, "Which QoS tool DROPS (or re-marks) traffic that exceeds a rate instead of buffering it?", {"Shaping", "Policing", "Queuing", "Classification"}, 1, "Shaping buffers and delays excess traffic; policing drops/re-marks it."},
{4, "Besides a non-default hostname, what does IOS need before RSA keys for SSH can be generated?", {"An enable password", "An ip domain-name", "A loopback interface", "A DHCP pool"}, 1, "The RSA key name is hostname.domain-name."},
{4, "Which command makes a router sync its clock from an NTP server?", {"ntp master 3", "ntp server 192.168.1.5", "clock set ntp", "ntp peer-client"}, 1, "'ntp master' makes the router an NTP server; 'ntp server x' makes it a client."},
// ---------------- 5 Security
{5, "What is a vulnerability?", {"A person who attacks a network", "A weakness in a system that could be exploited", "Software used to attack", "A countermeasure"}, 1, "Threat = potential danger, vulnerability = weakness, exploit = mechanism that uses the weakness, mitigation = reduces risk."},
{5, "Which command encrypts all plain-text passwords in the running configuration?", {"enable secret", "service password-encryption", "password encrypt all", "crypto key generate"}, 1, "It uses weak type-7 encryption - better than plain text, but use 'secret' commands where possible."},
{5, "Which privileged EXEC password is stored with a strong hash?", {"enable password", "enable secret", "line console password", "username password"}, 1, "enable secret uses a hash (type 5/8/9); if both exist, enable secret is used."},
{5, "Where should a STANDARD ACL be placed?", {"As close to the source as possible", "As close to the destination as possible", "On every interface", "Only on VTY lines"}, 1, "Standard ACLs match only the source, so placing them near the source could block too much."},
{5, "Which numbers identify standard IPv4 ACLs?", {"1-99 and 1300-1999", "100-199 and 2000-2699", "200-299", "1-199"}, 0, "Extended: 100-199 and 2000-2699."},
{5, "What is the wildcard mask for a /26 network?", {"0.0.0.63", "0.0.0.64", "255.255.255.192", "0.0.0.127"}, 0, "255.255.255.255 - 255.255.255.192 = 0.0.0.63"},
{5, "What is at the end of every ACL?", {"An implicit permit any", "An implicit deny any", "A remark", "Nothing"}, 1, "If no ACE matches, the packet is denied - always include needed permits."},
{5, "What is the default port-security violation mode?", {"Protect", "Restrict", "Shutdown", "Disable"}, 2, "Shutdown puts the port in err-disabled state; recover with shutdown / no shutdown."},
{5, "Which violation mode drops offending traffic, logs it and increments the counter WITHOUT disabling the port?", {"Protect", "Restrict", "Shutdown", "Sticky"}, 1, "Protect drops silently; restrict drops + logs; shutdown err-disables."},
{5, "With DHCP snooping, how should the port toward the legitimate DHCP server be set?", {"Untrusted", "Trusted", "Shutdown", "Access VLAN 1"}, 1, "Only trusted ports may send DHCP Offer/Ack; all ports are untrusted by default."},
{5, "Dynamic ARP Inspection validates ARP packets against:", {"The routing table", "The DHCP snooping binding table", "The MAC address table", "The NAT table"}, 1, "DAI drops ARP replies whose IP-MAC pair is not in the snooping bindings (or ARP ACL)."},
{5, "Which is true about TACACS+?", {"Uses UDP 1812", "Encrypts only the password", "Uses TCP 49 and encrypts the entire payload", "Is an IEEE standard"}, 2, "RADIUS: UDP 1812/1813, encrypts password only, combines authN/authZ. TACACS+: Cisco, TCP 49, separates AAA."},
{5, "WPA3-Personal replaces the PSK 4-way handshake authentication with:", {"TKIP", "SAE", "WEP", "LEAP"}, 1, "Simultaneous Authentication of Equals protects against offline dictionary attacks."},
{5, "Which is an example of multi-factor authentication?", {"Password + PIN", "Password + one-time code from a phone app", "Two different passwords", "Username + password"}, 1, "MFA combines different factor types: something you know, have, or are."},
{5, "Which technology is typically used for site-to-site VPNs over the Internet?", {"IPsec", "Telnet", "PPP", "STP"}, 0, "IPsec provides confidentiality, integrity, authentication and anti-replay."},
{5, "Which AAA component records what a user did and when?", {"Authentication", "Authorization", "Accounting", "Auditing VLAN"}, 2, "Authentication = who, Authorization = what you may do, Accounting = what you did."},
{5, "An email that tricks users into entering credentials on a fake site is:", {"DoS", "Phishing", "MAC flooding", "VLAN hopping"}, 1, "Phishing is social engineering; user awareness training is the main mitigation."},
// ---------------- 6 Automation
{6, "In SDN, which plane is centralized in the controller?", {"Data plane", "Control plane", "Physical plane", "Forwarding plane"}, 1, "The controller computes forwarding decisions; devices keep the data plane."},
{6, "What does a northbound API connect?", {"Controller and network devices", "Controller and applications/scripts", "Two switches", "Host and router"}, 1, "Southbound API = controller to devices (OpenFlow, NETCONF, RESTCONF)."},
{6, "Which HTTP verb is used to READ data from a REST API?", {"POST", "GET", "PUT", "DELETE"}, 1, "CRUD: Create=POST, Read=GET, Update=PUT/PATCH, Delete=DELETE."},
{6, "Which HTTP status code means a resource was successfully created?", {"200", "201", "404", "500"}, 1, "200 OK, 201 Created, 400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found, 500 server error."},
{6, "In JSON, values enclosed in square brackets [ ] form:", {"An object", "An array", "A string", "A key"}, 1, "{ } = object (key/value pairs), [ ] = ordered list (array)."},
{6, "Which configuration management tool is agentless and uses YAML playbooks over SSH?", {"Puppet", "Chef", "Ansible", "SaltStack (agent mode)"}, 2, "Puppet and Chef use agents (pull model); Ansible pushes over SSH."},
{6, "What is Terraform mainly used for?", {"Packet capture", "Declarative infrastructure-as-code provisioning", "Wireless site surveys", "Routing protocol"}, 1, "Terraform describes desired infrastructure in HCL files and builds it via providers."},
{6, "A major benefit of network automation is:", {"More manual CLI work", "Consistent configurations and fewer human errors", "No need for any documentation", "It removes the need for IP addressing"}, 1, "Automation scales changes quickly and consistently."},
{6, "In controller-based fabrics, the OVERLAY is:", {"The physical cabling", "The virtual network built on top of the underlay (e.g. VXLAN tunnels)", "The power supply", "The management VLAN"}, 1, "Underlay = physical IP network providing reachability; overlay = logical tunnels on top; fabric = both."},
{6, "Cisco Catalyst Center (DNA Center) is an example of:", {"A hypervisor", "An SDN controller for enterprise networks", "A routing protocol", "A firewall"}, 1, "It provides intent-based automation, assurance and APIs."},
{6, "How can predictive AI help network operations?", {"It replaces cabling", "It analyzes telemetry trends to forecast failures or congestion before they happen", "It assigns MAC addresses", "It disables logging"}, 1, "Predictive AI/ML finds patterns and anomalies; generative AI can help write configs and summarize issues."},
{6, "Which data format relies on indentation and is used by Ansible playbooks?", {"XML", "JSON", "YAML", "CSV"}, 2, "YAML is human-friendly; JSON uses braces; XML uses tags."},
{6, "Which statement about REST APIs is true?", {"They are stateful", "They are stateless - each request contains everything needed", "They only use UDP", "They require Telnet"}, 1, "REST uses HTTP(S), stateless, client-server, and usually JSON/XML payloads."},
{6, "Which is valid JSON?", {"{hostname: R1}", "{\"hostname\": \"R1\"}", "(\"hostname\" = \"R1\")", "[hostname => R1]"}, 1, "Keys must be strings in double quotes; key and value are separated by a colon."},
    };
    return b;
}

// =====================================================================  Flashcards
struct Card { const char* cat; const char* front; const char* back; };
static const std::vector<Card>& cards() {
    static const std::vector<Card> c = {
{"Ports", "FTP", "TCP 20 (data) / 21 (control)"}, {"Ports", "SSH", "TCP 22"}, {"Ports", "Telnet", "TCP 23"},
{"Ports", "SMTP", "TCP 25"}, {"Ports", "DNS", "UDP/TCP 53"}, {"Ports", "DHCP", "UDP 67 server / 68 client"},
{"Ports", "TFTP", "UDP 69"}, {"Ports", "HTTP / HTTPS", "TCP 80 / TCP 443"}, {"Ports", "POP3 / IMAP", "TCP 110 / TCP 143"},
{"Ports", "NTP", "UDP 123"}, {"Ports", "SNMP", "UDP 161 (agent) / 162 (traps)"}, {"Ports", "Syslog", "UDP 514"},
{"Ports", "RADIUS / TACACS+", "UDP 1812-1813 / TCP 49"}, {"Ports", "BGP", "TCP 179"}, {"Ports", "CAPWAP", "UDP 5246 control / 5247 data"},
{"AD", "Connected / Static", "0 / 1"}, {"AD", "EIGRP internal / external", "90 / 170"}, {"AD", "OSPF", "110"},
{"AD", "RIP", "120"}, {"AD", "eBGP / iBGP", "20 / 200"}, {"AD", "Unusable route", "255"},
{"Subnetting", "/25 mask & hosts", "255.255.255.128 - 126 hosts"}, {"Subnetting", "/26 mask & hosts", "255.255.255.192 - 62 hosts"},
{"Subnetting", "/27 mask & hosts", "255.255.255.224 - 30 hosts"}, {"Subnetting", "/28 mask & hosts", "255.255.255.240 - 14 hosts"},
{"Subnetting", "/29 mask & hosts", "255.255.255.248 - 6 hosts"}, {"Subnetting", "/30 mask & hosts", "255.255.255.252 - 2 hosts"},
{"Subnetting", "/20 mask & hosts", "255.255.240.0 - 4094 hosts"}, {"Subnetting", "/22 mask & hosts", "255.255.252.0 - 1022 hosts"},
{"Subnetting", "Private IPv4 ranges", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16"}, {"Subnetting", "APIPA range", "169.254.0.0/16"},
{"IPv6", "Link-local prefix", "FE80::/10"}, {"IPv6", "Global unicast prefix", "2000::/3"}, {"IPv6", "Unique local prefix", "FC00::/7"},
{"IPv6", "All-nodes / all-routers multicast", "FF02::1 / FF02::2"}, {"IPv6", "NDP RS / RA / NS / NA ICMPv6 types", "133 / 134 / 135 / 136"},
{"IPv6", "EUI-64 steps", "Split MAC, insert FFFE in the middle, flip the 7th bit"},
{"OSPF", "OSPF neighbor states", "Down > Init > 2-Way > ExStart > Exchange > Loading > Full"},
{"OSPF", "OSPF packet types", "1 Hello, 2 DBD, 3 LSR, 4 LSU, 5 LSAck"}, {"OSPF", "OSPF hello / dead (broadcast)", "10 s / 40 s"},
{"OSPF", "OSPF router-id order", "router-id cmd > highest loopback > highest active interface IP"},
{"OSPF", "OSPF multicast", "224.0.0.5 all OSPF routers\n224.0.0.6 DR/BDR"}, {"OSPF", "OSPF cost formula", "Reference BW (100 Mbps) / interface BW"},
{"EIGRP", "EIGRP feasibility condition", "Reported distance of backup < feasible distance of successor"},
{"EIGRP", "EIGRP hello / hold", "5 s / 15 s, multicast 224.0.0.10, IP protocol 88"},
{"STP", "STP port states (802.1D)", "Blocking > Listening > Learning > Forwarding (+ Disabled)"},
{"STP", "STP port costs", "10M=100, 100M=19, 1G=4, 10G=2"}, {"STP", "STP timers", "Hello 2 s, Max age 20 s, Forward delay 15 s"},
{"STP", "RSTP port roles", "Root, Designated, Alternate, Backup"}, {"STP", "Default bridge priority", "32768 (+ VLAN ID)"},
{"Switching", "DTP auto + auto =", "ACCESS (no trunk)"}, {"Switching", "LACP modes / PAgP modes", "active, passive / desirable, auto"},
{"Switching", "Port-security violation modes", "protect (drop), restrict (drop + log), shutdown (err-disable, default)"},
{"Services", "DHCP process", "DORA: Discover, Offer, Request, Acknowledge"},
{"Services", "Syslog levels 0-7", "Emergency, Alert, Critical, Error, Warning, Notification, Informational, Debugging"},
{"Services", "NAT terms", "Inside local (private), inside global (public), outside global, outside local"},
{"Security", "ACL placement", "Standard near DESTINATION\nExtended near SOURCE"},
{"Security", "ACL number ranges", "Standard 1-99, 1300-1999\nExtended 100-199, 2000-2699"},
{"Security", "AAA", "Authentication (who), Authorization (what), Accounting (log)"},
{"Wireless", "Wi-Fi security evolution", "WEP > WPA (TKIP) > WPA2 (AES-CCMP) > WPA3 (SAE)"},
{"Wireless", "802.11 standards", "b 2.4G 11M | a 5G 54M | g 2.4G 54M | n Wi-Fi4 | ac Wi-Fi5 | ax Wi-Fi6"},
{"Automation", "CRUD to HTTP", "Create=POST, Read=GET, Update=PUT/PATCH, Delete=DELETE"},
{"Automation", "SDN APIs", "Northbound = apps <-> controller\nSouthbound = controller <-> devices"},
{"FHRP", "HSRP default priority / timers", "100 / hello 3 s, hold 10 s"},
    };
    return c;
}

// =====================================================================  Glossary EN-AR
struct Term { const char* en; const char* ar; const char* desc; };
static const std::vector<Term>& glossary() {
    static const std::vector<Term> g = {
{"Network", "شبكة", "مجموعة أجهزة متصلة ببعض لتبادل البيانات"},
{"LAN", "شبكة محلية", "شبكة في مكان محدود مثل مبنى أو مكتب"},
{"WAN", "شبكة واسعة", "تربط شبكات في مناطق جغرافية بعيدة مثل الفروع"},
{"Router", "موجّه / راوتر", "جهاز في الطبقة الثالثة يربط شبكات مختلفة ويوجّه الحزم حسب عنوان IP"},
{"Switch", "مبدّل / سويتش", "جهاز في الطبقة الثانية يربط الأجهزة داخل الشبكة ويعتمد على عنوان MAC"},
{"Multilayer switch", "سويتش متعدد الطبقات", "سويتش يقدر يسوي توجيه (Layer 3) بين الـ VLANs"},
{"Access Point (AP)", "نقطة وصول لاسلكية", "تربط الأجهزة اللاسلكية بالشبكة السلكية"},
{"WLC", "متحكم الشبكة اللاسلكية", "جهاز يدير مجموعة APs مركزياً"},
{"Firewall", "جدار ناري", "يفلتر الحركة ويحمي الشبكة حسب سياسات أمنية"},
{"IPS", "نظام منع التسلل", "يراقب الحركة ويمنع الهجمات المعروفة"},
{"Hub", "مُجمّع", "جهاز قديم في الطبقة الأولى يرسل كل شيء لكل المنافذ"},
{"Packet", "حزمة", "وحدة البيانات في الطبقة الثالثة"},
{"Frame", "إطار", "وحدة البيانات في الطبقة الثانية"},
{"Segment", "مقطع", "وحدة البيانات في الطبقة الرابعة (TCP)"},
{"Encapsulation", "تغليف", "إضافة رؤوس (Headers) للبيانات عند نزولها بين الطبقات"},
{"Protocol", "بروتوكول", "مجموعة قواعد تحدد طريقة التواصل بين الأجهزة"},
{"Bandwidth", "عرض النطاق", "أقصى كمية بيانات يمكن نقلها في الثانية"},
{"Latency / Delay", "التأخير", "الوقت اللي تاخذه الحزمة للوصول"},
{"Jitter", "تذبذب التأخير", "اختلاف التأخير بين الحزم - يضر الصوت والفيديو"},
{"Throughput", "معدل النقل الفعلي", "كمية البيانات المنقولة فعلياً"},
{"IP address", "عنوان IP", "عنوان منطقي يحدد الجهاز في الشبكة (32 بت في IPv4)"},
{"MAC address", "العنوان الفيزيائي", "عنوان 48 بت مدمج في كرت الشبكة"},
{"Subnet mask", "قناع الشبكة الفرعية", "يحدد جزء الشبكة وجزء الأجهزة في عنوان IP"},
{"Subnetting", "تقسيم الشبكات", "تقسيم شبكة كبيرة إلى شبكات أصغر"},
{"VLSM", "قناع بطول متغير", "تقسيم الشبكة بأحجام مختلفة حسب الحاجة لتقليل الهدر"},
{"CIDR", "التوجيه بدون فئات", "كتابة القناع بصيغة /24 وإلغاء نظام الفئات"},
{"Wildcard mask", "القناع العكسي", "عكس القناع، يُستخدم في ACL و OSPF (0 = يطابق)"},
{"Default gateway", "البوابة الافتراضية", "عنوان الراوتر اللي يرسل له الجهاز أي حزمة لشبكة ثانية"},
{"Broadcast", "بث عام", "رسالة موجهة لكل الأجهزة في الشبكة"},
{"Unicast", "بث أحادي", "رسالة من جهاز لجهاز واحد"},
{"Multicast", "بث جماعي", "رسالة لمجموعة محددة من الأجهزة"},
{"Broadcast domain", "نطاق البث", "مجموعة الأجهزة اللي توصلها رسائل البث - الراوتر يفصلها"},
{"Collision domain", "نطاق التصادم", "منطقة ممكن يصير فيها تصادم - كل منفذ سويتش نطاق مستقل"},
{"Duplex", "الاتجاه (أحادي/ثنائي)", "Full = إرسال واستقبال معاً، Half = واحد في كل مرة"},
{"VLAN", "شبكة محلية افتراضية", "تقسيم السويتش منطقياً لعدة شبكات منفصلة"},
{"Trunk", "رابط ترنك", "رابط يحمل عدة VLANs بين السويتشات باستخدام 802.1Q"},
{"Access port", "منفذ وصول", "منفذ ينتمي لـ VLAN واحدة ويوصل له جهاز نهائي"},
{"Native VLAN", "الـ VLAN الأصلية", "الـ VLAN اللي تمر على الترنك بدون Tag"},
{"Tagging (802.1Q)", "الوسم", "إضافة رقم الـ VLAN داخل الإطار عند مروره على الترنك"},
{"Inter-VLAN routing", "التوجيه بين الشبكات الافتراضية", "السماح للأجهزة في VLANs مختلفة تتواصل عبر راوتر أو سويتش L3"},
{"Subinterface", "واجهة فرعية", "واجهة منطقية داخل واجهة فيزيائية (مثل g0/0.10)"},
{"SVI", "واجهة VLAN افتراضية", "واجهة interface vlan X على السويتش تحمل IP"},
{"Spanning Tree (STP)", "بروتوكول الشجرة الممتدة", "يمنع الحلقات (Loops) في الطبقة الثانية بإغلاق منافذ"},
{"Root bridge", "الجسر الجذر", "السويتش المركزي في STP صاحب أقل Bridge ID"},
{"Loop", "حلقة", "مسار دائري يسبب عاصفة بث وتعطل الشبكة"},
{"EtherChannel", "تجميع الروابط", "دمج عدة كوابل في رابط منطقي واحد لزيادة السرعة والاحتياط"},
{"Redundancy", "التكرار / الاحتياط", "وجود مسارات أو أجهزة بديلة عند الأعطال"},
{"Convergence", "التقارب", "الوقت اللي تتفق فيه كل الأجهزة على الجداول بعد أي تغيير"},
{"Routing table", "جدول التوجيه", "قائمة الشبكات المعروفة والمسار لكل وحدة"},
{"Static route", "مسار ثابت", "مسار يكتبه المسؤول يدوياً"},
{"Default route", "المسار الافتراضي", "0.0.0.0/0 يستخدم لأي وجهة غير معروفة"},
{"Dynamic routing", "التوجيه الديناميكي", "الراوترات تتبادل المسارات تلقائياً (OSPF, EIGRP, RIP)"},
{"Administrative Distance", "المسافة الإدارية", "درجة الثقة بمصدر المسار - الأقل أفضل"},
{"Metric", "المقياس", "قيمة يستخدمها البروتوكول لاختيار أفضل مسار"},
{"Hop", "قفزة", "كل راوتر تمر عليه الحزمة"},
{"Next hop", "القفزة التالية", "عنوان الراوتر التالي في الطريق للوجهة"},
{"Longest prefix match", "أطول تطابق للبادئة", "الراوتر يختار المسار الأكثر تحديداً"},
{"Neighbor / Adjacency", "جار / تجاور", "علاقة بين راوترين يتبادلون معلومات التوجيه"},
{"Area (OSPF)", "منطقة", "تقسيم شبكة OSPF لتقليل الحسابات - Area 0 هي العمود الفقري"},
{"DR / BDR", "الراوتر المعيّن / الاحتياطي", "في OSPF يمثل الشبكة متعددة الوصول لتقليل التحديثات"},
{"Link-state", "حالة الرابط", "نوع بروتوكولات تبني خريطة كاملة للشبكة (OSPF)"},
{"Distance vector", "متجه المسافة", "بروتوكولات تعرف المسافة والاتجاه فقط (RIP)"},
{"Autonomous System", "نظام مستقل", "مجموعة شبكات تحت إدارة واحدة"},
{"FHRP / HSRP", "بروتوكول احتياط البوابة", "يعطي بوابة افتراضية مشتركة بين راوترين"},
{"NAT", "ترجمة العناوين", "تحويل العناوين الخاصة إلى عامة للخروج للإنترنت"},
{"PAT / Overload", "ترجمة المنافذ", "عدة أجهزة تستخدم IP عام واحد بأرقام منافذ مختلفة"},
{"Public / Private IP", "عنوان عام / خاص", "العام على الإنترنت، الخاص داخل الشبكة فقط"},
{"DHCP", "التوزيع التلقائي للعناوين", "يعطي الأجهزة IP والقناع والبوابة و DNS تلقائياً"},
{"Lease", "مدة الإيجار", "المدة اللي يحتفظ فيها الجهاز بعنوان DHCP"},
{"DNS", "نظام أسماء النطاقات", "يحول اسم الموقع إلى عنوان IP"},
{"ARP", "بروتوكول تحليل العناوين", "يجيب عنوان MAC المقابل لعنوان IP"},
{"ICMP / Ping", "بروتوكول رسائل التحكم", "يستخدم لاختبار الاتصال وإرسال رسائل الأخطاء"},
{"Port number", "رقم المنفذ", "رقم يحدد التطبيق أو الخدمة في الطبقة الرابعة"},
{"Handshake", "المصافحة", "خطوات إنشاء اتصال TCP: SYN, SYN-ACK, ACK"},
{"QoS", "جودة الخدمة", "إعطاء أولوية لبعض أنواع الحركة مثل الصوت"},
{"ACL", "قائمة التحكم بالوصول", "قواعد تسمح أو تمنع الحركة حسب العناوين والمنافذ"},
{"Implicit deny", "المنع الضمني", "قاعدة مخفية في آخر كل ACL تمنع أي شيء ما تطابق"},
{"Port security", "أمن المنافذ", "تحديد عناوين MAC المسموح لها على منفذ السويتش"},
{"Authentication", "المصادقة", "التحقق من هوية المستخدم"},
{"Authorization", "التفويض", "تحديد الصلاحيات المسموحة للمستخدم"},
{"Accounting", "المحاسبة / التسجيل", "تسجيل ما قام به المستخدم"},
{"Encryption", "التشفير", "تحويل البيانات لصيغة غير مقروءة إلا بالمفتاح"},
{"VPN", "شبكة خاصة افتراضية", "نفق مشفر عبر الإنترنت يربط المواقع أو المستخدمين"},
{"Threat", "تهديد", "خطر محتمل ممكن يستغل ثغرة"},
{"Vulnerability", "ثغرة", "نقطة ضعف في النظام"},
{"Exploit", "استغلال", "طريقة أو أداة تستغل الثغرة"},
{"Phishing", "التصيد", "خداع المستخدم لسرقة بياناته عبر رسائل مزيفة"},
{"DoS / DDoS", "حجب الخدمة", "إغراق جهاز أو خدمة بالطلبات حتى تتوقف"},
{"SSID", "اسم الشبكة اللاسلكية", "الاسم اللي يظهر لشبكة الواي فاي"},
{"Channel", "قناة", "تردد محدد تعمل عليه الشبكة اللاسلكية"},
{"Roaming", "التجوال", "انتقال الجهاز بين APs بدون انقطاع"},
{"Console", "منفذ الكونسول", "اتصال مباشر بالجهاز عن طريق كيبل للإعداد الأولي"},
{"Running-config", "الإعدادات الحالية", "الإعدادات الموجودة في الذاكرة RAM وتضيع عند الإطفاء"},
{"Startup-config", "إعدادات الإقلاع", "الإعدادات المحفوظة في NVRAM وتُحمّل عند التشغيل"},
{"NVRAM / Flash", "ذاكرة دائمة / فلاش", "NVRAM لحفظ الإعدادات، Flash لحفظ نظام IOS"},
{"IOS", "نظام تشغيل سيسكو", "نظام التشغيل في أجهزة Cisco"},
{"SDN", "الشبكات المعرفة بالبرمجيات", "فصل التحكم ووضعه في Controller مركزي"},
{"Controller", "المتحكم", "برنامج مركزي يدير الأجهزة ويطبق السياسات"},
{"API", "واجهة برمجة التطبيقات", "طريقة تتواصل فيها البرامج مع بعض"},
{"JSON", "صيغة JSON", "صيغة نصية لتبادل البيانات بشكل مفتاح وقيمة"},
{"Virtualization", "المحاكاة الافتراضية", "تشغيل عدة أنظمة افتراضية على جهاز واحد"},
{"Cloud", "السحابة", "موارد حوسبة تقدمها شركة عبر الإنترنت (IaaS, PaaS, SaaS)"},
    };
    return g;
}

// =====================================================================  Study plan (CCNA 200-301 blueprint)
struct PlanItem { int domain; const char* text; };
static const std::vector<PlanItem>& studyPlan() {
    static const std::vector<PlanItem> p = {
{1, "1.1 Role of network components (routers, L2/L3 switches, NGFW/IPS, APs, controllers, endpoints, servers, PoE)"},
{1, "1.2 Topology architectures (2-tier, 3-tier, spine-leaf, WAN, SOHO, on-prem & cloud)"},
{1, "1.3 Physical interfaces & cabling (single/multimode fiber, copper, shared vs point-to-point)"},
{1, "1.4 Interface & cable issues (collisions, errors, duplex/speed mismatch)"},
{1, "1.5 Compare TCP to UDP"},
{1, "1.6 Configure & verify IPv4 addressing and subnetting"},
{1, "1.7 Private IPv4 addressing"},
{1, "1.8 Configure & verify IPv6 addressing and prefix"},
{1, "1.9 IPv6 address types (unicast, anycast, multicast, EUI-64)"},
{1, "1.10 Verify IP parameters on client OS (Windows, macOS, Linux)"},
{1, "1.11 Wireless principles (channels, SSID, RF, encryption)"},
{1, "1.12 Virtualization fundamentals (VMs, containers, VRFs)"},
{1, "1.13 Switching concepts (MAC learning/aging, flooding, MAC table)"},
{2, "2.1 Configure & verify VLANs spanning multiple switches"},
{2, "2.2 Interswitch connectivity (trunks, 802.1Q, native VLAN)"},
{2, "2.3 Layer 2 discovery protocols (CDP, LLDP)"},
{2, "2.4 Layer 2/3 EtherChannel (LACP)"},
{2, "2.5 Rapid PVST+ operation (root, port roles/states, PortFast, BPDU guard)"},
{2, "2.6 Cisco wireless architectures and AP modes"},
{2, "2.7 Physical connections of WLAN components (AP, WLC, access/trunk, LAG)"},
{2, "2.8 Device management access (Telnet, SSH, HTTP(S), console, TACACS+/RADIUS, cloud)"},
{2, "2.9 Wireless LAN GUI configuration (WLAN creation, security, QoS profiles)"},
{3, "3.1 Components of the routing table"},
{3, "3.2 Forwarding decision (longest match, AD, metric)"},
{3, "3.3 IPv4 & IPv6 static routing (default, network, host, floating)"},
{3, "3.4 Single-area OSPFv2 (neighbors, p2p, broadcast DR/BDR, router ID)"},
{3, "3.5 First hop redundancy protocols (HSRP, VRRP, GLBP)"},
{4, "4.1 Inside source NAT (static and pools)"},
{4, "4.2 NTP client and server mode"},
{4, "4.3 Role of DHCP and DNS"},
{4, "4.4 SNMP in network operations"},
{4, "4.5 Syslog facilities and levels"},
{4, "4.6 DHCP client and relay"},
{4, "4.7 QoS per-hop behavior (classification, marking, queuing, policing, shaping)"},
{4, "4.8 Remote access with SSH"},
{4, "4.9 TFTP / FTP"},
{5, "5.1 Security concepts (threats, vulnerabilities, exploits, mitigation)"},
{5, "5.2 Security program elements (awareness, training, physical access)"},
{5, "5.3 Device access control with local passwords"},
{5, "5.4 Password policies, MFA, certificates, biometrics"},
{5, "5.5 IPsec remote-access and site-to-site VPNs"},
{5, "5.6 Configure & verify access control lists"},
{5, "5.7 Layer 2 security (DHCP snooping, DAI, port security)"},
{5, "5.8 AAA concepts"},
{5, "5.9 Wireless security protocols (WPA, WPA2, WPA3)"},
{5, "5.10 Configure WLAN with WPA2 PSK in the GUI"},
{6, "6.1 How automation impacts network management"},
{6, "6.2 Traditional vs controller-based networking"},
{6, "6.3 Software-defined architecture (overlay, underlay, fabric)"},
{6, "6.4 AI (generative & predictive) and machine learning in network operations"},
{6, "6.5 REST-based APIs (authentication, CRUD, HTTP verbs, encoding)"},
{6, "6.6 Configuration management (Ansible, Terraform)"},
{6, "6.7 Components of JSON-encoded data"},
    };
    return p;
}

// =====================================================================  Tips (Arabic)
static const std::vector<std::string>& tips() {
    static const std::vector<std::string> t = {
"احفظ جدول القوى للعدد 2 (2,4,8,...,256) - هو مفتاح السبنيتينق السريع.",
"قاعدة الـ Block Size: اطرح قيمة القناع من 256 في الأوكتت المهم، والشبكات تكون مضاعفات الناتج.",
"في الـ VLSM ابدأ دائماً بأكبر شبكة ثم الأصغر - هذا يمنع التداخل.",
"بعد كل إعداد في باكيت ترايسر اكتب: copy running-config startup-config.",
"إذا الواجهة administratively down فالحل غالباً no shutdown.",
"الـ ACL القياسية قريب من الوجهة، والموسعة قريب من المصدر.",
"كل ACL في آخرها deny any مخفية - لا تنسَ permit للحركة المسموحة.",
"أطول تطابق (Longest prefix match) يأتي قبل الـ AD عند اختيار المسار.",
"OSPF: الـ Process ID محلي ولا يلزم يتطابق، لكن الـ Area والـ Timers لازم تتطابق.",
"استخدم do show ip interface brief وأنت داخل وضع الإعداد بدل ما تطلع.",
"الـ Native VLAN لازم تكون نفسها على طرفي الترنك.",
"على سويتش 3560 اكتب switchport trunk encapsulation dot1q قبل switchport mode trunk.",
"Simulation Mode في باكيت ترايسر يوريك رحلة الحزمة خطوة بخطوة - أفضل أداة للفهم.",
"الـ DHCP لا يعبر الراوتر إلا بـ ip helper-address على الواجهة اللي جهة الأجهزة.",
"لو الجهاز أخذ 169.254.x.x معناه ما وصل لسيرفر الـ DHCP.",
"ذاكر 25 دقيقة وارتح 5 دقائق (Pomodoro) - استخدم المؤقت في الصفحة الرئيسية.",
"حل 10 أسئلة سبنيتينق يومياً حتى تصير تحلها في أقل من 30 ثانية.",
"في الاختبار اقرأ آخر سطر في السؤال أولاً حتى تعرف المطلوب بالضبط.",
"PortFast + BPDU Guard على منافذ الأجهزة النهائية فقط، وليس على روابط السويتشات.",
"لـ PAT استخدم كلمة overload في آخر أمر الـ NAT.",
"SSH يحتاج: hostname و ip domain-name و crypto key و username و login local.",
"Wildcard = 255.255.255.255 ناقص القناع.",
"في IPv6 تقدر تستخدم :: مرة وحدة بس في العنوان.",
"HSRP: الـ Preempt مطفي افتراضياً - فعّله لو تبي الراوتر الأقوى يرجع Active.",
"EtherChannel: كل المنافذ لازم نفس السرعة والـ Duplex والـ VLANs.",
"اختبار CCNA 200-301 مدته 120 دقيقة تقريباً - تدرّب على إدارة الوقت.",
"راجع الأقسام اللي نسبتها أعلى: IP Connectivity 25% ثم Fundamentals و Access 20% لكل واحد.",
"اكتب أوامر اللاب بيدك بدل النسخ - هذا يثبتها في ذاكرتك.",
"لو OSPF ما كوّن جوار: تحقق من الـ Area والـ Subnet والـ Timers والـ Passive interface.",
"راجع الـ Flashcards قبل النوم - التكرار المتباعد يثبّت المعلومة.",
    };
    return t;
}

// =====================================================================  Guided labs
static std::vector<Topic> labTopics() {
    return {
{"Lab 1 - Basic device setup & SSH", R"~(
GOAL : Secure a router and a switch and manage them with SSH.
DEVICES: 1x 2911 router (R1), 1x 2960 switch (S1), 1x PC
TOPOLOGY: PC f0 -- f0/1 S1 g0/1 -- g0/0 R1
ADDRESSING:
  R1 g0/0      192.168.1.1 /24
  S1 VLAN 1    192.168.1.2 /24   gateway 192.168.1.1
  PC           192.168.1.10 /24  gateway 192.168.1.1

TASKS
 1. Set hostnames R1 / S1, disable DNS lookup, banner MOTD.
 2. Enable secret "class", console & VTY password "cisco", encrypt passwords.
 3. Configure IP addresses (R1 g0/0, S1 SVI VLAN 1 + default gateway, PC).
 4. Configure SSH v2 with user admin / Admin123 on both devices; VTY = SSH only.
 5. Save the configs.

SOLUTION (R1)
 enable
 conf t
 hostname R1
 no ip domain-lookup
 banner motd # Authorized Access Only #
 enable secret class
 service password-encryption
 line console 0
  password cisco
  login
 interface g0/0
  ip address 192.168.1.1 255.255.255.0
  no shutdown
 ip domain-name ccna.local
 username admin privilege 15 secret Admin123
 crypto key generate rsa general-keys modulus 1024
 ip ssh version 2
 line vty 0 4
  login local
  transport input ssh
 end
 wr
(S1 same, plus: interface vlan 1 / ip address 192.168.1.2 255.255.255.0 / no shutdown /
 ip default-gateway 192.168.1.1 / line vty 0 15)

VERIFY
 PC> ping 192.168.1.1        PC> ssh -l admin 192.168.1.1
 R1# show ip ssh             R1# show running-config | include username
)~"},
{"Lab 2 - VLANs, trunk & Router-on-a-Stick", R"~(
GOAL : Two VLANs that can talk to each other through R1.
TOPOLOGY: PC1 (f0/1) & PC2 (f0/11) -- S1 g0/1 (trunk) -- g0/0 R1
ADDRESSING:
  VLAN 10 SALES  192.168.10.0/24  GW 192.168.10.1   PC1 192.168.10.10
  VLAN 20 HR     192.168.20.0/24  GW 192.168.20.1   PC2 192.168.20.10

TASKS
 1. Create VLAN 10 SALES and 20 HR on S1.
 2. f0/1-10 -> VLAN 10, f0/11-20 -> VLAN 20 (access).
 3. g0/1 -> trunk allowing 10,20.
 4. R1 subinterfaces g0/0.10 and g0/0.20 with dot1Q encapsulation.
 5. Ping PC1 <-> PC2.

SOLUTION
 S1: vlan 10 / name SALES / vlan 20 / name HR
     interface range f0/1 - 10 / switchport mode access / switchport access vlan 10
     interface range f0/11 - 20 / switchport mode access / switchport access vlan 20
     interface g0/1 / switchport mode trunk / switchport trunk allowed vlan 10,20
 R1: interface g0/0 / no shutdown
     interface g0/0.10 / encapsulation dot1Q 10 / ip address 192.168.10.1 255.255.255.0
     interface g0/0.20 / encapsulation dot1Q 20 / ip address 192.168.20.1 255.255.255.0

VERIFY
 S1# show vlan brief      S1# show interfaces trunk
 R1# show ip interface brief   (subinterfaces up/up)
 PC1> ping 192.168.20.10   (first ping may time out because of ARP)
CHALLENGE: add VLAN 99 management and give S1 an SVI 192.168.99.2.
)~"},
{"Lab 3 - Static & default routing (3 routers)", R"~(
GOAL : Full reachability between three LANs with static routes only.
TOPOLOGY: LAN1 - R1 s0/0/0 ===== s0/0/0 R2 s0/0/1 ===== s0/0/0 R3 - LAN3
                                          |
                                        LAN2
ADDRESSING:
  LAN1 192.168.1.0/24 (R1 g0/0 .1)   LAN2 192.168.2.0/24 (R2 g0/0 .1)
  LAN3 192.168.3.0/24 (R3 g0/0 .1)
  R1-R2 10.1.1.0/30 (R1 .1 DCE, R2 .2)   R2-R3 10.2.2.0/30 (R2 .1 DCE, R3 .2)

TASKS
 1. Address all interfaces; set clock rate 64000 on DCE ends.
 2. R1 and R3 are stub routers -> one DEFAULT route each.
 3. R2 needs specific static routes to LAN1 and LAN3.
 4. Bonus: floating static backup route with AD 5.

SOLUTION
 R1: ip route 0.0.0.0 0.0.0.0 10.1.1.2
 R3: ip route 0.0.0.0 0.0.0.0 10.2.2.1
 R2: ip route 192.168.1.0 255.255.255.0 10.1.1.1
     ip route 192.168.3.0 255.255.255.0 10.2.2.2

VERIFY
 show ip route        (S and S* entries)      show controllers s0/0/0
 PC LAN1> tracert 192.168.3.10   -> 3 hops
)~"},
{"Lab 4 - Single-area OSPFv2", R"~(
GOAL : Replace static routes of Lab 3 with OSPF area 0.
TASKS
 1. Remove the static routes (no ip route ...).
 2. Configure OSPF process 1 with router-ids 1.1.1.1 / 2.2.2.2 / 3.3.3.3.
 3. Advertise all networks into area 0 using wildcard masks.
 4. Make LAN interfaces passive.
 5. Give R1 a default route to an "ISP" loopback and propagate it.

SOLUTION (R1)
 router ospf 1
  router-id 1.1.1.1
  network 192.168.1.0 0.0.0.255 area 0
  network 10.1.1.0 0.0.0.3 area 0
  passive-interface g0/0
  default-information originate
 ip route 0.0.0.0 0.0.0.0 loopback 0      ! simulated ISP
(R2: router-id 2.2.2.2, networks 192.168.2.0/24, 10.1.1.0/30, 10.2.2.0/30
 R3: router-id 3.3.3.3, networks 192.168.3.0/24, 10.2.2.0/30)

VERIFY
 show ip ospf neighbor          -> FULL
 show ip route ospf             -> O and O*E2 routes
 show ip ospf interface brief   -> cost, state
 show ip protocols
CHALLENGE: change the cost on R1 s0/0/0 to 100 and watch the path change.
)~"},
{"Lab 5 - DHCP server, relay & NAT (PAT) to the Internet", R"~(
GOAL : PCs receive addresses automatically and browse a "web server" on the ISP side.
TOPOLOGY: PCs -- S1 -- g0/0 R1 g0/1 -- ISP router -- Web server 8.8.8.10
ADDRESSING:
  LAN 192.168.10.0/24 GW .1      R1-ISP 209.165.200.224/30 (R1 .226, ISP .225)
  ISP LAN 8.8.8.0/24 (ISP .1, server .10)

TASKS
 1. R1 as DHCP server: exclude .1-.10, pool LAN with gateway and DNS 8.8.8.10.
 2. Default route on R1 toward ISP.  ISP has NO route to 192.168.10.0 (private!).
 3. PAT: translate the LAN to R1 g0/1 address.
 4. Server: HTTP on, DNS record www.ccna.com -> 8.8.8.10.

SOLUTION (R1)
 ip dhcp excluded-address 192.168.10.1 192.168.10.10
 ip dhcp pool LAN
  network 192.168.10.0 255.255.255.0
  default-router 192.168.10.1
  dns-server 8.8.8.10
 interface g0/0
  ip nat inside
 interface g0/1
  ip address 209.165.200.226 255.255.255.252
  ip nat outside
  no shutdown
 ip route 0.0.0.0 0.0.0.0 209.165.200.225
 access-list 1 permit 192.168.10.0 0.0.0.255
 ip nat inside source list 1 interface g0/1 overload

VERIFY
 PC> ipconfig /renew  -> 192.168.10.11
 PC> Web Browser http://www.ccna.com
 R1# show ip nat translations    R1# show ip dhcp binding
CHALLENGE: move DHCP to a server on another subnet and use ip helper-address.
)~"},
{"Lab 6 - Standard & extended ACLs", R"~(
GOAL : Apply security policy.
NETWORKS: SALES 192.168.10.0/24, HR 192.168.20.0/24, SERVERS 192.168.30.0/24
          (web/ftp server 192.168.30.10), all on R1 (g0/0.10, .20, g0/1).
POLICY
 1. HR may NOT reach the web server by HTTP, but everything else is allowed.
 2. Only PC 192.168.10.5 may SSH to R1.
 3. SALES may not ping the SERVERS network.

SOLUTION
 ip access-list extended HR-IN
  deny tcp 192.168.20.0 0.0.0.255 host 192.168.30.10 eq www
  permit ip any any
 interface g0/0.20
  ip access-group HR-IN in              ! extended -> near the SOURCE
 access-list 5 permit host 192.168.10.5
 line vty 0 4
  access-class 5 in
 ip access-list extended SALES-IN
  deny icmp 192.168.10.0 0.0.0.255 192.168.30.0 0.0.0.255 echo
  permit ip any any
 interface g0/0.10
  ip access-group SALES-IN in

VERIFY
 show access-lists  (watch the match counters)   show ip interface g0/0.20
 Test from HR PC: browser to 192.168.30.10 fails, ping works.
)~"},
{"Lab 7 - Wireless with WPA2 (home router & AP)", R"~(
GOAL : Laptops join a secure Wi-Fi and reach the wired LAN.
DEVICES: WRT300N (or Home Router), 2 laptops, 1 wired PC
TASKS
 1. GUI > Setup: router IP 192.168.0.1/24, DHCP enabled 192.168.0.100 - 149.
 2. Wireless > Basic: SSID CCNA-HOME, channel 6.
 3. Wireless > Security: WPA2 Personal, AES, passphrase Cisco12345.
 4. Administration: change the admin password.  Save Settings each page.
 5. Laptops: replace NIC with WPC300N, PC Wireless > Connect > enter key.
VERIFY
 Laptop> ipconfig -> 192.168.0.10x     ping 192.168.0.1     ping wired PC
EXTRA (AccessPoint-PT): connect AP port 0 to the switch; Config > Port 1:
 SSID, WPA2-PSK, key, AES. The AP is Layer 2 - DHCP comes from the router.
)~"},
{"Lab 8 - EtherChannel + STP root control", R"~(
GOAL : Redundant, fast links between S1-S2-S3 with predictable root bridge.
TOPOLOGY: S1 g0/1-2 <==> S2 g0/1-2 (EtherChannel), S1 f0/23 - S3, S2 f0/23 - S3
TASKS
 1. Rapid PVST+ on all switches.
 2. S1 = root primary for VLAN 1,10; S2 = root secondary.
 3. LACP Port-channel 1 between S1 and S2 as a trunk.
 4. PortFast + BPDU Guard on PC ports.
SOLUTION
 all: spanning-tree mode rapid-pvst
 S1:  spanning-tree vlan 1,10 root primary
 S2:  spanning-tree vlan 1,10 root secondary
 S1 & S2:
  interface range g0/1 - 2
   channel-group 1 mode active
  interface port-channel 1
   switchport mode trunk
VERIFY
 show etherchannel summary   (Po1 SU, ports P)
 show spanning-tree vlan 10  (S1 "This bridge is the root"; one S3 port ALTN/BLK)
)~"},
    };
}

// =====================================================================  Troubleshooting guides
static std::vector<Topic> troubleTopics() {
    return {
{"PC cannot ping its default gateway", R"~(
Step 1  PC: ipconfig /all - correct IP, mask, gateway? (not 169.254.x.x)
Step 2  Is the cable connected / link lights green? (Physical layer)
Step 3  Switch: show interfaces status - port connected? err-disabled?
        err-disabled -> port security / BPDU guard: shutdown + no shutdown after fixing
Step 4  Switch: show vlan brief - is the PC port in the right VLAN?
Step 5  Trunk to router: show interfaces trunk - VLAN allowed & active?
Step 6  Router: show ip interface brief - gateway interface up/up? correct IP?
        ROAS: subinterface encapsulation dot1Q <right VLAN>?  physical int no shutdown?
Step 7  Router ACL inbound on that interface?  show ip interface g0/0
Step 8  Duplicate IP?  arp -a on PC, show arp on router
)~"},
{"PC pings gateway but not a remote network / Internet", R"~(
Step 1  tracert <destination> - where does it stop?
Step 2  On the router where it stops: show ip route <destination> - route exists?
        Missing -> add static route / check routing protocol / default route
Step 3  Check the RETURN path - the far router needs a route back to your LAN!
Step 4  Routing protocol neighbors up? show ip ospf neighbor / show ip eigrp neighbors
Step 5  Private addresses to Internet? NAT needed - show ip nat translations
Step 6  ACLs along the path (implicit deny) - show access-lists (counters)
Step 7  DNS? ping by IP works but name fails -> check DNS server on the PC
)~"},
{"Trunk / VLAN traffic not passing between switches", R"~(
Step 1  show interfaces trunk on BOTH switches - is the port listed?
Step 2  Modes: access vs trunk, or dynamic auto + dynamic auto -> no trunk
Step 3  L3 switch: needs 'switchport trunk encapsulation dot1q' first
Step 4  Native VLAN mismatch (CDP message %CDP-4-NATIVE_VLAN_MISMATCH)
Step 5  VLAN allowed list: switchport trunk allowed vlan ... (use 'add')
Step 6  VLAN exists on BOTH switches? show vlan brief (VTP client/transparent?)
Step 7  STP blocking the port? show spanning-tree vlan X
)~"},
{"OSPF neighbors not forming", R"~(
Check with: show ip ospf neighbor / show ip ospf interface / debug ip ospf adj
[ ] Interfaces up/up and in the same subnet with the same mask
[ ] Same AREA number on both sides
[ ] Same hello & dead timers
[ ] Not configured as passive-interface on the link
[ ] Unique router IDs (duplicate RID breaks adjacency)
[ ] Authentication type & key match
[ ] Same network type (broadcast vs point-to-point) & MTU (stuck in EXSTART)
[ ] Network statement wildcard actually covers the interface IP
[ ] ACL blocking OSPF (IP protocol 89 / 224.0.0.5)
Note: 2WAY between DROTHERs is NORMAL on Ethernet.
)~"},
{"DHCP clients get 169.254.x.x (APIPA)", R"~(
Step 1  Is the PC set to DHCP? Try ipconfig /release then /renew
Step 2  Router: show ip dhcp pool - pool network matches the interface subnet?
Step 3  Pool exhausted?  show ip dhcp binding / excluded range too big?
Step 4  DHCP server on another subnet -> ip helper-address <server> on the
        CLIENT-facing interface (subinterface for each VLAN)
Step 5  Server side: route back to the client subnet exists?
Step 6  Switch: DHCP snooping enabled? uplink must be 'ip dhcp snooping trust'
Step 7  show ip dhcp conflict - clear ip dhcp conflict *
)~"},
{"NAT / PAT not working", R"~(
Step 1  ip nat inside on LAN interfaces, ip nat outside on the WAN (not reversed!)
Step 2  ACL in 'ip nat inside source list X' matches the LAN subnets (wildcards!)
Step 3  PAT needs the word 'overload'
Step 4  Default route toward the ISP exists
Step 5  Generate traffic, then show ip nat translations / show ip nat statistics
Step 6  Static NAT for servers: correct inside local / inside global order
Step 7  ISP must route the public (inside global) addresses back to you
)~"},
{"Port err-disabled", R"~(
Causes  : port-security violation, BPDU Guard, EtherChannel misconfig, UDLD, loop
Step 1  show interfaces status err-disabled     show port-security interface f0/x
Step 2  show logging  -> reason
Step 3  Fix the cause (remove the extra device / correct config)
Step 4  interface f0/x -> shutdown -> no shutdown
Auto    errdisable recovery cause psecure-violation / bpduguard
        errdisable recovery interval 300
)~"},
{"Serial link up / down or down / down", R"~(
down/down : cable unplugged or other side shut (no shutdown on both)
up/down   : Layer 2 issue
   - clock rate missing on the DCE side -> show controllers s0/0/0
   - encapsulation mismatch (HDLC vs PPP) -> show interfaces s0/0/0
   - PPP authentication failure (CHAP username = peer hostname, same password)
admin down: no shutdown
)~"},
{"SSH / Telnet login fails", R"~(
[ ] Reachability: ping the device management IP (switch needs SVI + default-gateway)
[ ] ip domain-name + crypto key generated (show ip ssh -> enabled, version 2)
[ ] username ... secret ... exists and 'login local' on line vty
[ ] transport input ssh (or telnet ssh)
[ ] VTY access-class ACL permits your PC
[ ] Hostname must not be the default 'Router'/'Switch' when generating keys
[ ] login block-for may have locked you out temporarily
)~"},
{"Wireless client cannot connect", R"~(
[ ] Client has a WIRELESS card (WPC300N / PT-LAPTOP-NM-1W) and is powered on
[ ] SSID typed exactly (case-sensitive)
[ ] Same security: WPA2-PSK + AES on both, passphrase correct (min 8 chars)
[ ] Within range of the AP (move it closer in the workspace)
[ ] After connecting: IP via DHCP? The AP is Layer 2 -> router/server must give DHCP
[ ] AP Ethernet port in the correct VLAN on the switch
[ ] MAC filtering on home router?
)~"},
    };
}

// =====================================================================  Extra protocol topics
static std::vector<Topic> extraProtocolTopics() {
    return {
{"IPsec VPN (site-to-site & remote access)", R"~(
Definition : A VPN creates a private, encrypted tunnel over a public network (Internet).
             IPsec is the standard framework used for it at Layer 3.
Services   : Confidentiality (encryption: AES), Integrity (hash: SHA), Authentication
             (pre-shared keys / certificates), Anti-replay.
How it works: IKE (Internet Key Exchange) phase 1 builds a secure management tunnel
             and authenticates peers; phase 2 negotiates the IPsec SAs that protect data.
             Protocols: ESP (encrypts + authenticates, IP 50), AH (authentication only, IP 51).
             Modes: tunnel (whole packet encapsulated - site-to-site) / transport.
Types      : Site-to-site: two routers/firewalls connect whole networks (always on).
             Remote access: a user's laptop connects with a VPN client (e.g. Cisco
             AnyConnect / Secure Client) - often SSL/TLS or IPsec.
             GRE over IPsec: GRE carries multicast/routing protocols, IPsec encrypts.
Example    : HQ 10.1.0.0/16 and Branch 10.2.0.0/16 linked by an IPsec tunnel between
             their edge routers over the Internet.
)~"},
{"Virtualization, containers, VRF & cloud", R"~(
Virtual machine : full OS running on a hypervisor with virtual CPU, RAM, NIC.
Hypervisor      : Type 1 bare metal (ESXi, Hyper-V, KVM) / Type 2 hosted (VirtualBox).
Container       : packages an app + its libraries sharing the host OS kernel (Docker,
                  Kubernetes) - lighter and faster to start than VMs.
vSwitch         : virtual switch inside the hypervisor connecting VMs to VLANs/uplinks.
VRF             : Virtual Routing and Forwarding - several separate routing tables on one
                  router; the same IP range can exist in different VRFs (used by ISPs).
Cloud models    : IaaS (you manage OS+apps: AWS EC2), PaaS (you manage apps), SaaS
                  (ready software: Office 365). Deployment: public, private, hybrid, community.
Characteristics : on-demand self service, broad network access, resource pooling,
                  rapid elasticity, measured service.
)~"},
{"Security concepts & password policies", R"~(
Threat        : potential danger (a hacker, malware, natural disaster).
Vulnerability : weakness (unpatched OS, weak password, open port).
Exploit       : tool/method that uses a vulnerability.
Mitigation    : technique that reduces risk (patching, ACL, training).
Attacks       : malware (virus, worm, trojan, ransomware), phishing / spear phishing,
                DoS/DDoS, man-in-the-middle, reconnaissance, password attacks
                (brute force, dictionary), spoofing (IP, MAC, ARP, DHCP).
Security program: user awareness, training, physical access control (badges, locks,
                cameras).
Passwords     : length + complexity, change policy, no reuse, lockout.
                Alternatives: MFA (know + have + are), certificates (PKI), biometrics.
Device access : enable secret, local usernames with secret, service password-encryption,
                exec-timeout, login block-for, SSH only, AAA with RADIUS/TACACS+.
)~"},
{"Verify IP settings on client operating systems", R"~(
Windows : ipconfig  |  ipconfig /all  |  ipconfig /release /renew  |  ipconfig /flushdns
          route print  |  arp -a  |  ping  |  tracert  |  nslookup  |  netstat -an
macOS   : ifconfig  |  networksetup -getinfo Wi-Fi  |  netstat -rn  |  ping  |  traceroute
          System Settings > Network > Details
Linux   : ip address (ip a)  |  ip route  |  ifconfig (old)  |  ping  |  traceroute
          cat /etc/resolv.conf (DNS)  |  nmcli
What to check: IP address & mask, default gateway, DNS servers, MAC, DHCP lease.
Example : Windows shows "Autoconfiguration IPv4 169.254.10.5" -> no DHCP server reached.
)~"},
{"AI & machine learning in network operations", R"~(
Predictive AI / ML : learns from telemetry (CPU, interface errors, latency, Wi-Fi RF) to
                     detect anomalies and forecast failures or congestion before users
                     notice (e.g. "this AP will be overloaded at 10:00").
Generative AI      : creates new content - drafts configurations, explains logs,
                     summarizes incidents, answers natural-language questions about the
                     network (AI assistants in controllers).
Use cases          : AIOps, root-cause analysis, capacity planning, security threat
                     detection, intent-based networking.
Cautions           : always verify generated configs, data privacy, model errors
                     ("hallucinations"), keep a human in the loop.
)~"},
    };
}

// #############################################################################
//  PART 4 - WINDOWS GUI
// #############################################################################
using std::string;
using std::vector;
using std::wstring;

// ============================================================ globals
static HINSTANCE gInst;
static HWND gMain, gNav, gAppTitle;
static int gDpi = 96;
static int S(int v) { return MulDiv(v, gDpi, 96); }
static const int NAVW = 250;

static HFONT fUI, fUIB, fTitle, fSub, fMono, fBig, fNav, fNavHdr, fCard, fQ, fSmall;
static HBRUSH brWhite, brSoft, brSide;
static const COLORREF C_SIDE = RGB(22, 30, 46), C_ACCENT = RGB(0, 120, 212), C_SIDETXT = RGB(222, 228, 238),
                      C_HDR = RGB(120, 136, 160), C_SOFT = RGB(246, 248, 251), C_GRAY = RGB(100, 110, 125),
                      C_GOOD = RGB(16, 124, 16), C_BAD = RGB(196, 43, 28), C_TITLE = RGB(20, 30, 50);

static vector<HWND> gCtl;
static std::set<HWND> gSoftSet, gGraySet;
static HWND gOut = nullptr, gList = nullptr, gTimerLbl = nullptr, gFeedback = nullptr, gCard = nullptr;
static int gFeedbackState = 0;   // 0 neutral, 1 good, 2 bad
static std::function<void(int, int)> gLayout;
static std::function<void()> gPrimary;
static std::map<long long, std::function<void()>> gHandlers;
static int gPage = -1;
static std::mt19937 gRng((unsigned)GetTickCount());

// ============================================================ string helpers
static wstring W(const string& s, bool crlf = true) {
    string t;
    if (crlf) {
        t.reserve(s.size() + s.size() / 20);
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '\n' && (i == 0 || s[i - 1] != '\r')) t += '\r';
            t += s[i];
        }
    } else t = s;
    int n = MultiByteToWideChar(CP_UTF8, 0, t.c_str(), (int)t.size(), nullptr, 0);
    wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, t.c_str(), (int)t.size(), &w[0], n);
    return w;
}
static string U(const wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    string r;
    for (char c : s) if (c != '\r') r += c;
    return r;
}
static string getText(HWND h) {
    int n = GetWindowTextLengthW(h);
    wstring w(n + 1, 0);
    GetWindowTextW(h, &w[0], n + 1);
    w.resize(n);
    return U(w);
}
static void setText(HWND h, const string& s) { SetWindowTextW(h, W(s).c_str()); }

// ============================================================ persistence
static std::map<string, string> gData;
static wstring dataPath() {
    wchar_t p[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, p))) {
        wstring d = wstring(p) + L"\\CCNA Companion";
        CreateDirectoryW(d.c_str(), nullptr);
        return d + L"\\progress.txt";
    }
    return L"ccna_companion_progress.txt";
}
static void loadData() {
    std::ifstream f(dataPath().c_str());
    string l;
    while (std::getline(f, l)) {
        size_t e = l.find('=');
        if (e != string::npos) gData[l.substr(0, e)] = l.substr(e + 1);
    }
}
static void saveData() {
    std::ofstream f(dataPath().c_str(), std::ios::trunc);
    for (auto& kv : gData) f << kv.first << "=" << kv.second << "\n";
}
static long long geti(const string& k, long long d = 0) {
    auto it = gData.find(k);
    if (it == gData.end() || it->second.empty()) return d;
    try { return std::stoll(it->second); } catch (...) { return d; }
}
static void seti(const string& k, long long v) { gData[k] = std::to_string(v); }
static void addi(const string& k, long long v) { seti(k, geti(k) + v); }

static string today() {
    SYSTEMTIME t; GetLocalTime(&t);
    char b[16]; sprintf(b, "%04d-%02d-%02d", t.wYear, t.wMonth, t.wDay);
    return b;
}
static bool parseDate(const string& s, std::tm& tm) {
    int y, m, d;
    if (sscanf(s.c_str(), "%d-%d-%d", &y, &m, &d) != 3 || m < 1 || m > 12 || d < 1 || d > 31 || y < 2000) return false;
    tm = {}; tm.tm_year = y - 1900; tm.tm_mon = m - 1; tm.tm_mday = d; tm.tm_hour = 12;
    return true;
}
static long daysBetween(const string& a, const string& b) {
    std::tm ta, tb;
    if (!parseDate(a, ta) || !parseDate(b, tb)) return -99999;
    time_t x = mktime(&ta), y = mktime(&tb);
    return (long)((y - x) / 86400 + ((y - x) % 86400 > 43200 ? 1 : 0));
}
static void updateStreak() {
    string t = today(), last = gData["lastDay"];
    if (last == t) return;
    long d = last.empty() ? -1 : daysBetween(last, t);
    seti("streak", d == 1 ? geti("streak") + 1 : 1);
    if (geti("streak") > geti("bestStreak")) seti("bestStreak", geti("streak"));
    gData["lastDay"] = t;
    saveData();
}

// ============================================================ control helpers
static HWND mk(LPCWSTR cls, const wstring& txt, DWORD style, int x, int y, int w, int h, int id = 0, HFONT f = nullptr, DWORD ex = 0) {
    HWND hw = CreateWindowExW(ex, cls, txt.c_str(), WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h), gMain,
                              (HMENU)(INT_PTR)id, gInst, nullptr);
    SendMessageW(hw, WM_SETFONT, (WPARAM)(f ? f : fUI), TRUE);
    gCtl.push_back(hw);
    return hw;
}
static int CX() { return NAVW + 24; }
static HWND label(int x, int y, int w, int h, const string& t, HFONT f = nullptr, bool gray = false) {
    HWND hw = mk(L"STATIC", W(t), SS_LEFT | SS_NOPREFIX, CX() + x, y, w, h, 0, f);
    if (gray) gGraySet.insert(hw);
    return hw;
}
static HWND edit(int x, int y, int w, const string& t, int h = 26, bool multi = false) {
    DWORD st = WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL;
    if (multi) st = WS_BORDER | WS_TABSTOP | ES_MULTILINE | ES_WANTRETURN | WS_VSCROLL | ES_AUTOVSCROLL;
    HWND hw = mk(L"EDIT", W(t), st, CX() + x, y, w, h, 0, nullptr, WS_EX_CLIENTEDGE);
    SendMessageW(hw, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELONG(S(4), S(4)));
    return hw;
}
static HWND button(int x, int y, int w, const string& t, int id, int h = 30, bool def = false) {
    return mk(L"BUTTON", W(t), WS_TABSTOP | (def ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON), CX() + x, y, w, h, id);
}
static HWND combo(int x, int y, int w, const vector<string>& items, int id, int sel = 0) {
    HWND hw = mk(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, CX() + x, y, w, 300, id);
    for (auto& s : items) SendMessageW(hw, CB_ADDSTRING, 0, (LPARAM)W(s).c_str());
    SendMessageW(hw, CB_SETCURSEL, sel, 0);
    return hw;
}
static HWND check(int x, int y, int w, const string& t, int id, bool on) {
    HWND hw = mk(L"BUTTON", W(t), BS_AUTOCHECKBOX | WS_TABSTOP, CX() + x, y, w, 24, id);
    SendMessageW(hw, BM_SETCHECK, on ? BST_CHECKED : BST_UNCHECKED, 0);
    return hw;
}
static bool checked(HWND h) { return SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED; }
static int csel(HWND h) { return (int)SendMessageW(h, CB_GETCURSEL, 0, 0); }
static HWND outBox(int y, bool mono = true, int x = 0) {
    HWND hw = mk(L"EDIT", L"", WS_BORDER | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                 CX() + x, y, 400, 200, 0, mono ? fMono : fUI, WS_EX_CLIENTEDGE);
    SendMessageW(hw, EM_SETLIMITTEXT, 0x7FFFFFFE, 0);
    SendMessageW(hw, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELONG(S(8), S(8)));
    gSoftSet.insert(hw);
    return hw;
}
static void on(int id, int code, std::function<void()> f) { gHandlers[((long long)id << 16) | code] = f; }
static void place(HWND h, int x, int y, int w, int hh) { if (h) MoveWindow(h, x, y, std::max(10, w), std::max(10, hh), TRUE); }
static void setOut(const string& s) { if (gOut) { setText(gOut, s); } }

static void pageHeader(const string& title, const string& sub) {
    label(0, 14, 900, 36, title, fTitle);
    label(0, 52, 900, 22, sub, fSub, true);
}

static void copyToClipboard(const string& s) {
    wstring w = W(s);
    if (!OpenClipboard(gMain)) return;
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    memcpy(GlobalLock(g), w.c_str(), (w.size() + 1) * sizeof(wchar_t));
    GlobalUnlock(g);
    SetClipboardData(CF_UNICODETEXT, g);
    CloseClipboard();
}
static void saveTextFile(const string& content, const wchar_t* defName) {
    wchar_t file[MAX_PATH];
    wcscpy(file, defName);
    OPENFILENAMEW of = {};
    of.lStructSize = sizeof(of);
    of.hwndOwner = gMain;
    of.lpstrFilter = L"Text files (*.txt)\0*.txt\0All files\0*.*\0";
    of.lpstrFile = file;
    of.nMaxFile = MAX_PATH;
    of.lpstrDefExt = L"txt";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&of)) return;
    std::ofstream f(file, std::ios::binary);
    f << "\xEF\xBB\xBF";
    for (char c : content) { if (c == '\n') f << '\r'; f << c; }
    MessageBoxW(gMain, L"File saved.\nتم حفظ الملف.", L"CCNA Companion", MB_ICONINFORMATION);
}

// ============================================================ shared content
static vector<Topic> gCmdTopics, gProtoTopics, gLabTopics, gTroubleTopics, gCheatTopics;

static string topicsAsText(const string& title, const vector<Topic>& v) {
    string s = string(78, '=') + "\n  " + title + "\n" + string(78, '=') + "\n";
    for (auto& t : v) s += "\n" + string(78, '-') + "\n  " + t.title + "\n" + string(78, '-') + t.body;
    return s;
}
static string fullReference() {
    return "CCNA COMPANION - FULL REFERENCE\n\n" + cc::cheatSheet() + "\n" + topicsAsText("PACKET TRACER COMMANDS", gCmdTopics) +
           "\n" + topicsAsText("PROTOCOLS & CONCEPTS", gProtoTopics) + "\n" + topicsAsText("GUIDED LABS", gLabTopics) + "\n" +
           topicsAsText("TROUBLESHOOTING", gTroubleTopics);
}
static string searchTopics(const string& keyRaw) {
    string key = cc::lower(cc::trim(keyRaw));
    if (key.empty()) return "Type a keyword, e.g.  nat  trunk  ospf  443  dhcp  wildcard";
    std::ostringstream o;
    int hits = 0;
    auto scan = [&](const string& grp, const vector<Topic>& v) {
        for (auto& t : v) {
            std::istringstream in(t.body);
            string l; bool printed = false;
            bool th = cc::lower(t.title).find(key) != string::npos;
            while (std::getline(in, l)) {
                if (cc::lower(l).find(key) != string::npos) {
                    if (!printed) { o << "\n[" << grp << "]  " << t.title << "\n"; printed = true; }
                    o << "    " << l << "\n";
                    ++hits;
                }
            }
            if (th && !printed) { o << "\n[" << grp << "]  " << t.title << "   (title match)\n"; ++hits; }
        }
    };
    scan("COMMANDS", gCmdTopics);
    scan("PROTOCOLS", gProtoTopics);
    scan("LABS", gLabTopics);
    scan("TROUBLESHOOTING", gTroubleTopics);
    for (auto& g : glossary())
        if (cc::lower(g.en).find(key) != string::npos || string(g.ar).find(keyRaw) != string::npos) {
            o << "\n[GLOSSARY]  " << g.en << "  =  " << g.ar << "\n    " << g.desc << "\n";
            ++hits;
        }
    if (!hits) return "No results for \"" + key + "\".  لا توجد نتائج";
    return std::to_string(hits) + " result(s) for \"" + key + "\":\n" + o.str();
}

// ============================================================ progress summary
static int planDone(int domain, int* total = nullptr) {
    string p = gData["plan"];
    auto& sp = studyPlan();
    int d = 0, t = 0;
    for (size_t i = 0; i < sp.size(); ++i) {
        if (domain && sp[i].domain != domain) continue;
        ++t;
        if (i < p.size() && p[i] == '1') ++d;
    }
    if (total) *total = t;
    return d;
}
static string pct(long long a, long long b) {
    if (b <= 0) return "-";
    char buf[32]; sprintf(buf, "%.0f%%", 100.0 * a / b);
    return buf;
}
static string progressText(bool full) {
    std::ostringstream o;
    long long so = geti("subOk"), st = geti("subTot");
    long long mo = 0, mt = 0;
    for (int d = 1; d <= 6; ++d) { mo += geti("mcqOk" + std::to_string(d)); mt += geti("mcqTot" + std::to_string(d)); }
    int pt; int pd = planDone(0, &pt);
    string known = gData["known"];
    int kn = (int)std::count(known.begin(), known.end(), '1');

    o << "  Day streak .............. " << geti("streak") << " day(s)   (best " << geti("bestStreak") << ")\n";
    o << "  Study time (timer) ...... " << geti("studyMin") << " min  in " << geti("pomos") << " session(s)\n";
    o << "  Subnetting practice ..... " << so << " / " << st << " correct  (" << pct(so, st) << ")   best streak " << geti("subBest") << "\n";
    o << "  CCNA quiz ............... " << mo << " / " << mt << " correct  (" << pct(mo, mt) << ")\n";
    o << "  Best exam simulation .... " << (geti("examBest", -1) < 0 ? string("-") : std::to_string(geti("examBest")) + "%") << "\n";
    o << "  Flashcards known ........ " << kn << " / " << cards().size() << "\n";
    o << "  Study plan .............. " << pd << " / " << pt << " topics  (" << pct(pd, pt) << ")\n";
    string ed = gData["examDate"];
    if (!ed.empty()) {
        long d = daysBetween(today(), ed);
        if (d > 0) o << "  Exam date ............... " << ed << "   -> " << d << " day(s) left\n";
        else if (d == 0) o << "  Exam date ............... TODAY! Good luck!\n";
        else o << "  Exam date ............... " << ed << " (passed - set a new date)\n";
    }
    if (full) {
        o << "\n  QUIZ ACCURACY & PLAN BY DOMAIN\n  " << string(76, '-') << "\n";
        const int weight[] = {0, 20, 20, 25, 10, 15, 10};
        int weakest = 0; double weakScore = 2.0;
        for (int d = 1; d <= 6; ++d) {
            long long a = geti("mcqOk" + std::to_string(d)), b = geti("mcqTot" + std::to_string(d));
            int tt; int dd = planDone(d, &tt);
            char line[200];
            sprintf(line, "  %-34s exam %2d%%   quiz %4lld/%-4lld %-5s  plan %d/%d", DOMAINS[d], weight[d], a, b, pct(a, b).c_str(), dd, tt);
            o << line << "\n";
            double sc = (b >= 3 ? (double)a / b : 0.5) * 0.6 + (tt ? (double)dd / tt : 0) * 0.4;
            sc -= weight[d] / 400.0;
            if (sc < weakScore) { weakScore = sc; weakest = d; }
        }
        o << "\n  Recommendation / التوصية:\n  -> Focus next on: " << DOMAINS[weakest] << "\n";
        o << "     ركّز على هذا القسم: حل أسئلة الاختبار فيه وراجع موضوعاته في خطة المذاكرة.\n";
        if (st < 30) o << "  -> Do at least 10 subnetting questions a day (target: 30 seconds each).\n";
    }
    return o.str();
}

// ============================================================ timer (pomodoro)
static int gTimerLeft = 25 * 60, gTimerLen = 25 * 60;
static bool gTimerRun = false;
static string timerStr() {
    char b[16]; sprintf(b, "%02d:%02d", gTimerLeft / 60, gTimerLeft % 60);
    return b;
}
static void updateTitle() {
    string t = "CCNA Companion";
    if (gTimerRun) t += "   -   " + timerStr();
    SetWindowTextW(gMain, W(t).c_str());
    if (gTimerLbl) setText(gTimerLbl, timerStr());
}

static void showPage(int idx);
// ============================================================ PAGES
static void pageHome();
static void pageSubnet();
static void pageVlsm();
static void pageSummary();
static void pageConvert();
static void pageConfig();
static void pageRef(const string& title, const string& sub, vector<Topic>* topics, bool mono);
static void pageGlossary();
static void pageSubQuiz();
static void pageMcq();
static void pageCards();
static void pagePlan();
static void pageProgress();

struct NavItem { string label; bool header; std::function<void()> build; };
static vector<NavItem> gNavItems;

// ---------------------------------------------------------------- Home
static void pageHome() {
    pageHeader("Welcome to your CCNA journey!", "أهلاً بك - رفيقك في رحلة تعلم CCNA 200-301");
    label(0, 92, 300, 22, "Exam date  /  موعد الاختبار", fUIB);
    HWND ed = edit(0, 118, 170, gData["examDate"]);
    SendMessageW(ed, EM_SETCUEBANNER, TRUE, (LPARAM)L"YYYY-MM-DD");
    button(180, 116, 110, "Save date", 1043);
    label(0, 168, 300, 22, "Study timer  /  مؤقت المذاكرة", fUIB);
    gTimerLbl = label(0, 192, 300, 64, timerStr(), fBig);
    HWND mins = combo(0, 262, 140, {"25 minutes", "45 minutes", "60 minutes", "15 minutes"}, 1044,
                      gTimerLen == 45 * 60 ? 1 : gTimerLen == 60 * 60 ? 2 : gTimerLen == 15 * 60 ? 3 : 0);
    HWND bs = button(0, 298, 140, gTimerRun ? "Pause" : "Start", 1040);
    button(150, 298, 140, "Reset", 1041);
    label(0, 350, 300, 22, "Tip of the moment  /  نصيحة", fUIB);
    auto& tp = tips();
    HWND tip = mk(L"STATIC", W(tp[gRng() % tp.size()]), SS_RIGHT, CX(), 376, 300, 110, 0, fUI, WS_EX_RTLREADING);
    button(0, 492, 140, "Another tip", 1042);
    label(320, 92, 400, 22, "Your progress  /  تقدّمك", fUIB);
    gOut = outBox(118, true, 320);
    string intro =
        progressText(false) +
        "\n  WHAT CAN I DO HERE?  -  وش أقدر أسوي هنا؟\n  " + string(70, '-') +
        "\n  TOOLS     Subnet calculator, VLSM, route summarization, IPv6 / EUI-64,\n"
        "            binary converter and a config generator for Packet Tracer labs.\n"
        "  LEARN     Packet Tracer commands, protocols, 8 guided labs, troubleshooting\n"
        "            guides, an English-Arabic glossary and cheat sheets.\n"
        "  PRACTICE  Unlimited subnetting questions, CCNA quiz with exam simulation,\n"
        "            and flashcards.\n"
        "  PROGRESS  Official exam topics checklist and your statistics.\n"
        "\n  Daily routine idea:  25 min study + 10 subnetting questions + 10 quiz\n"
        "  questions + review flashcards.   Use Ctrl+C to copy any output.\n";
    setOut(intro);
    gLayout = [](int w, int h) { place(gOut, S(CX() + 320), S(118), w - S(CX() + 320) - S(20), h - S(118) - S(20)); };
    on(1043, 0, [ed]() {
        string d = cc::trim(getText(ed));
        std::tm tm;
        if (!d.empty() && !parseDate(d, tm)) { MessageBoxW(gMain, L"Use the format YYYY-MM-DD, e.g. 2027-03-15", L"Date", MB_ICONWARNING); return; }
        gData["examDate"] = d; saveData(); showPage(1);
    });
    on(1040, 0, [bs]() { gTimerRun = !gTimerRun; setText(bs, gTimerRun ? "Pause" : "Start"); updateTitle(); });
    on(1041, 0, [bs]() { gTimerRun = false; gTimerLeft = gTimerLen; setText(bs, "Start"); updateTitle(); });
    on(1044, 1, [mins]() {
        int m[] = {25, 45, 60, 15};
        gTimerLen = m[std::max(0, csel(mins))] * 60;
        if (!gTimerRun) gTimerLeft = gTimerLen;
        updateTitle();
    });
    on(1042, 0, [tip]() { auto& t = tips(); setText(tip, t[gRng() % t.size()]); });
    gPrimary = nullptr;
}

// ---------------------------------------------------------------- Subnet
static void pageSubnet() {
    pageHeader("Subnet Calculator", "حاسبة السبنتة: اكتب IP مع البريفكس أو الماسك، واختر طريقة التقسيم");
    label(0, 92, 220, 22, "IP address  (e.g. 192.168.1.130/26)", fUIB);
    HWND ip = edit(0, 116, 260, "192.168.1.130/26");
    label(275, 92, 250, 22, "Operation", fUIB);
    HWND op = combo(275, 116, 260, {"Information only", "Divide by number of subnets", "Divide by hosts per subnet", "Divide by new prefix"}, 1060);
    label(550, 92, 120, 22, "Value", fUIB);
    HWND val = edit(550, 116, 90, "");
    button(655, 114, 120, "Calculate", 1001, 30, true);
    button(785, 114, 90, "Copy", 1002);
    label(0, 150, 900, 20, "Accepted:  192.168.1.130/26   |   10.0.0.5 255.255.0.0   |   172.16.5.4 20   |   192.168.1.1 (classful)   - press Enter to calculate", fSmall, true);
    gOut = outBox(176);
    auto run = [ip, op, val]() { setOut(cc::subnetCalc(getText(ip), std::max(0, csel(op)), getText(val))); };
    gPrimary = run;
    on(1001, 0, run);
    on(1060, 1, run);
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    gLayout = [](int w, int h) { place(gOut, S(CX()), S(176), w - S(CX()) - S(20), h - S(176) - S(20)); };
    run();
}

// ---------------------------------------------------------------- VLSM
static void pageVlsm() {
    pageHeader("VLSM Calculator", "تقسيم VLSM: الشبكات تتوزع من الأكبر للأصغر بدون تداخل، مع كونفيق جاهز");
    label(0, 92, 220, 22, "Major network", fUIB);
    HWND net = edit(0, 116, 200, "192.168.10.0/24");
    label(215, 92, 420, 22, "Hosts per subnet  (100 50 20 2 2  or  SALES:100 HR:50 WAN1:2)", fUIB);
    HWND req = edit(215, 116, 430, "SALES:100 HR:50 IT:20 WAN1:2 WAN2:2");
    HWND cfg = check(0, 152, 520, "Generate router config (subinterfaces, DHCP, OSPF)", 1061, true);
    button(660, 114, 110, "Calculate", 1001, 30, true);
    button(780, 114, 90, "Copy", 1002);
    gOut = outBox(184);
    auto run = [net, req, cfg]() { setOut(cc::vlsmCalc(getText(net), getText(req), checked(cfg))); };
    gPrimary = run;
    on(1001, 0, run);
    on(1061, 0, run);
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    gLayout = [](int w, int h) { place(gOut, S(CX()), S(184), w - S(CX()) - S(20), h - S(184) - S(20)); };
    run();
}

// ---------------------------------------------------------------- Summarization
static void pageSummary() {
    pageHeader("Route Summarization", "تلخيص المسارات (Supernetting): اكتب الشبكات وكل وحدة في سطر");
    label(0, 92, 300, 22, "Networks (one per line)", fUIB);
    HWND in = edit(0, 116, 260, "172.16.0.0/24\r\n172.16.1.0/24\r\n172.16.2.0/24\r\n172.16.3.0/24", 200, true);
    button(0, 324, 125, "Summarize", 1001);
    button(135, 324, 125, "Copy", 1002);
    gOut = outBox(116, true, 280);
    auto run = [in]() { setOut(cc::summarize(getText(in))); };
    gPrimary = nullptr;
    on(1001, 0, run);
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    gLayout = [](int w, int h) { place(gOut, S(CX() + 280), S(116), w - S(CX() + 280) - S(20), h - S(116) - S(20)); };
    run();
}

// ---------------------------------------------------------------- Converters
static void pageConvert() {
    pageHeader("Converters & IPv6 Tools", "محوّلات: ثنائي/عشري/ست عشري، IPv6، EUI-64، الوايلدكارد، ومدى العناوين");
    int y = 92;
    label(0, y + 4, 190, 22, "Number / IP / binary IP", fUIB);
    HWND n1 = edit(195, y, 330, "192.168.1.1");
    button(535, y - 2, 170, "Convert", 1050);
    y += 38;
    label(0, y + 4, 190, 22, "IPv6 address", fUIB);
    HWND v6 = edit(195, y, 330, "2001:0DB8:0000:0000:0000:FF00:0042:8329/64");
    button(535, y - 2, 170, "Expand / compress", 1051);
    y += 38;
    label(0, y + 4, 190, 22, "MAC  +  IPv6 prefix", fUIB);
    HWND mac = edit(195, y, 160, "0011.2233.4455");
    HWND pf = edit(365, y, 160, "2001:db8:acad:1::/64");
    button(535, y - 2, 170, "EUI-64", 1052);
    y += 38;
    label(0, y + 4, 190, 22, "Mask / wildcard / prefix", fUIB);
    HWND wc = edit(195, y, 330, "255.255.255.224");
    button(535, y - 2, 170, "Mask <-> Wildcard", 1053);
    y += 38;
    label(0, y + 4, 190, 22, "IP range  (start - end)", fUIB);
    HWND r1 = edit(195, y, 160, "192.168.1.10");
    HWND r2 = edit(365, y, 160, "192.168.1.40");
    button(535, y - 2, 170, "Range -> CIDR", 1054);
    y += 42;
    gOut = outBox(y);
    on(1050, 0, [n1]() { setOut(cc::convertNumber(getText(n1))); });
    on(1051, 0, [v6]() { setOut(cc::ipv6Tool(getText(v6))); });
    on(1052, 0, [mac, pf]() { setOut(cc::eui64Tool(getText(mac), getText(pf))); });
    on(1053, 0, [wc]() { setOut(cc::wildcardTool(getText(wc))); });
    on(1054, 0, [r1, r2]() { setOut(cc::rangeTool(getText(r1), getText(r2))); });
    gPrimary = [n1, v6, mac, pf, wc, r1, r2]() {
        HWND f = GetFocus();
        if (f == v6) setOut(cc::ipv6Tool(getText(v6)));
        else if (f == mac || f == pf) setOut(cc::eui64Tool(getText(mac), getText(pf)));
        else if (f == wc) setOut(cc::wildcardTool(getText(wc)));
        else if (f == r1 || f == r2) setOut(cc::rangeTool(getText(r1), getText(r2)));
        else setOut(cc::convertNumber(getText(n1)));
    };
    gLayout = [y](int w, int h) { place(gOut, S(CX()), S(y), w - S(CX()) - S(20), h - S(y) - S(20)); };
    setOut(cc::convertNumber("192.168.1.1"));
}

// ---------------------------------------------------------------- Config builder
static void pageConfig() {
    pageHeader("Packet Tracer Config Builder", "مولّد الإعدادات: عبّي البيانات ويطلع لك كونفيق كامل للراوتر والسويتش جاهز للنسخ");
    struct F { const char* lbl; const char* def; int x, y, w; };
    const F fs[] = {
        {"Router name", "R1", 0, 92, 110}, {"Switch name", "S1", 120, 92, 110}, {"Enable secret", "class", 240, 92, 110},
        {"Line password", "cisco", 360, 92, 110}, {"Domain", "ccna.local", 480, 92, 130}, {"SSH user", "admin", 620, 92, 110},
        {"SSH password", "Admin123", 740, 92, 110},
        {"Router LAN int", "g0/0", 0, 146, 110}, {"Switch trunk port", "g0/1", 120, 146, 110}, {"Mgmt VLAN", "99", 240, 146, 110},
        {"WAN interface", "s0/0/0", 360, 146, 110}, {"WAN IP / prefix", "209.165.200.226/30", 480, 146, 130},
        {"ISP gateway", "209.165.200.225", 620, 146, 230},
    };
    static HWND e[13];
    for (int i = 0; i < 13; ++i) {
        label(fs[i].x, fs[i].y, fs[i].w, 20, fs[i].lbl, fSmall, true);
        e[i] = edit(fs[i].x, fs[i].y + 20, fs[i].w, fs[i].def);
    }
    label(0, 200, 520, 20, "VLANs - one per line:  <id> <name> <network/prefix> [switch ports]", fUIB);
    HWND vl = edit(0, 222, 520, "10 SALES 192.168.10.0/24 f0/1-10\r\n20 HR 192.168.20.0/24 f0/11-20\r\n30 IT 192.168.30.0/26 f0/21-22\r\n99 MGMT 192.168.99.0/24", 96, true);
    HWND cD = check(540, 200, 150, "DHCP pools", 1101, true);
    HWND cN = check(540, 224, 150, "NAT / PAT", 1102, true);
    HWND cS = check(540, 248, 150, "SSH", 1103, true);
    HWND cP = check(700, 200, 160, "Port security", 1104, false);
    HWND cF = check(700, 224, 160, "PortFast + BPDU guard", 1105, true);
    label(540, 274, 100, 20, "Routing", fSmall, true);
    HWND rt = combo(600, 272, 150, {"None (static default)", "OSPF area 0", "EIGRP 100", "RIP v2"}, 1062, 1);
    button(0, 326, 150, "Generate config", 1001, 30, true);
    button(160, 326, 100, "Copy", 1002);
    button(270, 326, 130, "Save as .txt", 1003);
    gOut = outBox(364);
    auto run = [vl, cD, cN, cS, cP, cF, rt]() {
        cc::ConfigInput c;
        c.rName = getText(e[0]); c.sName = getText(e[1]); c.secret = getText(e[2]); c.pass = getText(e[3]);
        c.domain = getText(e[4]); c.user = getText(e[5]); c.userPass = getText(e[6]); c.lanIf = getText(e[7]);
        c.trunkPort = getText(e[8]);
        string mv = cc::trim(getText(e[9]));
        c.mgmtVlan = cc::isNumber(mv) ? std::stoi(mv) : -1;
        c.wanIf = getText(e[10]); c.wanIp = getText(e[11]); c.isp = getText(e[12]);
        c.vlans = getText(vl);
        c.dhcp = checked(cD); c.nat = checked(cN); c.ssh = checked(cS); c.portsec = checked(cP); c.portfast = checked(cF);
        c.routing = std::max(0, csel(rt));
        setOut(cc::buildConfig(c));
    };
    gPrimary = run;
    on(1001, 0, run);
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    on(1003, 0, []() { saveTextFile(getText(gOut), L"lab_config.txt"); });
    gLayout = [](int w, int h) { place(gOut, S(CX()), S(364), w - S(CX()) - S(20), h - S(364) - S(20)); };
    run();
}

// ---------------------------------------------------------------- Reference pages (topics)
static void pageRef(const string& title, const string& sub, vector<Topic>* topics, bool mono) {
    pageHeader(title, sub);
    HWND q = edit(0, 92, 260, "");
    SendMessageW(q, EM_SETCUEBANNER, TRUE, (LPARAM)L"Search everything...  ابحث");
    button(270, 90, 100, "Search", 1004, 30, true);
    button(380, 90, 90, "Copy", 1002);
    button(480, 90, 160, "Export all to .txt", 1006);
    gList = mk(L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_TABSTOP, CX(), 134, 300, 300, 1005, fUI);
    SendMessageW(gList, LB_SETHORIZONTALEXTENT, S(560), 0);
    for (auto& t : *topics) SendMessageW(gList, LB_ADDSTRING, 0, (LPARAM)W(t.title, false).c_str());
    gOut = outBox(134, mono, 310);
    auto show = [topics]() {
        int i = (int)SendMessageW(gList, LB_GETCURSEL, 0, 0);
        if (i >= 0 && i < (int)topics->size()) setOut("  " + (*topics)[i].title + "\n  " + string(70, '=') + (*topics)[i].body);
    };
    on(1005, LBN_SELCHANGE, show);
    auto search = [q]() { setOut(searchTopics(getText(q))); SendMessageW(gList, LB_SETCURSEL, (WPARAM)-1, 0); };
    on(1004, 0, search);
    gPrimary = search;
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    on(1006, 0, []() { saveTextFile(fullReference(), L"CCNA_Reference.txt"); });
    gLayout = [](int w, int h) {
        place(gList, S(CX()), S(134), S(300), h - S(134) - S(20));
        place(gOut, S(CX() + 310), S(134), w - S(CX() + 310) - S(20), h - S(134) - S(20));
    };
    SendMessageW(gList, LB_SETCURSEL, 0, 0);
    show();
}

// ---------------------------------------------------------------- Glossary
static string glossaryText(const string& filter) {
    std::ostringstream o;
    string f = cc::lower(cc::trim(filter));
    int n = 0;
    for (auto& g : glossary()) {
        if (!f.empty() && cc::lower(g.en).find(f) == string::npos && string(g.ar).find(cc::trim(filter)) == string::npos &&
            string(g.desc).find(cc::trim(filter)) == string::npos)
            continue;
        o << g.en << "   =   " << g.ar << "\n      " << g.desc << "\n\n";
        ++n;
    }
    if (!n) return "No match.  لا توجد نتائج";
    return std::to_string(n) + " term(s)  -  مصطلح\n\n" + o.str();
}
static void pageGlossary() {
    pageHeader("Glossary  English - Arabic", "قاموس المصطلحات: اكتب الكلمة بالعربي أو الإنجليزي وتظهر النتائج مباشرة");
    HWND q = edit(0, 92, 320, "");
    SendMessageW(q, EM_SETCUEBANNER, TRUE, (LPARAM)L"Type to filter...  اكتب للبحث");
    button(330, 90, 90, "Copy", 1002);
    gOut = outBox(134, false);
    int id = 1070;
    SetWindowLongPtrW(q, GWLP_ID, id);
    on(id, EN_CHANGE, [q]() { setOut(glossaryText(getText(q))); });
    on(1002, 0, []() { copyToClipboard(getText(gOut)); });
    gPrimary = nullptr;
    gLayout = [](int w, int h) { place(gOut, S(CX()), S(134), w - S(CX()) - S(20), h - S(134) - S(20)); };
    setOut(glossaryText(""));
}

// ---------------------------------------------------------------- Subnetting practice
static cc::SubnetQ gSQ;
static bool gSQAnswered = true;
static DWORD gSQStart = 0;
static int gSQSessOk = 0, gSQSessTot = 0, gSQStreak = 0;

static void pageSubQuiz() {
    pageHeader("Subnetting Practice", "تمارين السبنتة: أسئلة لا نهائية - اكتب الجواب واضغط Enter");
    label(0, 92, 120, 22, "Question type", fUIB);
    HWND ty = combo(0, 116, 260, {"Random mix", "Network address", "Broadcast address", "Usable hosts", "First host", "Last host",
                                   "Subnet mask", "Prefix for N hosts", "Wildcard mask", "Number of subnets", "Valid host? (yes/no)"}, 1060);
    button(270, 114, 140, "New question", 1009);
    HWND sc = label(430, 118, 500, 22, "", fUIB);
    HWND qlbl = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY, CX(), 160, 860, 64, 0, fQ);
    gSoftSet.insert(qlbl);
    label(0, 236, 120, 22, "Your answer", fUIB);
    HWND ans = edit(0, 260, 300, "", 30);
    button(310, 260, 110, "Check", 1001, 30, true);
    button(430, 260, 130, "Show solution", 1008);
    gFeedback = label(0, 300, 860, 26, "", fUIB);
    gOut = outBox(334);
    auto score = [sc]() {
        setText(sc, "Session " + std::to_string(gSQSessOk) + "/" + std::to_string(gSQSessTot) + "    Streak " + std::to_string(gSQStreak) +
                        "    All-time " + std::to_string(geti("subOk")) + "/" + std::to_string(geti("subTot")));
    };
    auto next = [ty, qlbl, ans, score]() {
        int t = csel(ty) - 1;
        gSQ = cc::makeSubnetQuestion(t, gRng);
        setText(qlbl, gSQ.question);
        setText(ans, "");
        setText(gFeedback, "");
        gFeedbackState = 0;
        setOut("Tip: block size = 256 - mask octet. Networks are multiples of the block size.\n"
               "Answers: IPs like 192.168.1.64, numbers like 62, prefixes like /26, yes/no.");
        gSQAnswered = false;
        gSQStart = GetTickCount();
        SetFocus(ans);
        score();
    };
    auto checkA = [ans, score, next]() {
        if (gSQAnswered) { next(); return; }
        string a = getText(ans);
        if (cc::trim(a).empty()) return;
        bool ok = cc::checkAnswer(gSQ, a);
        double secs = (GetTickCount() - gSQStart) / 1000.0;
        ++gSQSessTot; addi("subTot", 1);
        char t[64]; sprintf(t, "%.0f s", secs);
        if (ok) {
            ++gSQSessOk; ++gSQStreak; addi("subOk", 1);
            if (gSQStreak > geti("subBest")) seti("subBest", gSQStreak);
            setText(gFeedback, string("Correct! ممتاز    (") + t + ")    - press Enter for the next question");
            gFeedbackState = 1;
        } else {
            gSQStreak = 0;
            setText(gFeedback, "Not quite - correct answer: " + gSQ.answers[0] + "    (" + t + ")    - press Enter for the next question");
            gFeedbackState = 2;
        }
        saveData();
        setOut("Solution:\n" + gSQ.explanation);
        gSQAnswered = true;
        InvalidateRect(gFeedback, nullptr, TRUE);
        score();
    };
    gPrimary = checkA;
    on(1001, 0, checkA);
    on(1009, 0, next);
    on(1060, 1, next);
    on(1008, 0, []() {
        if (!gSQAnswered) { gSQAnswered = true; ++gSQSessTot; addi("subTot", 1); gSQStreak = 0; saveData(); }
        setText(gFeedback, "Answer: " + gSQ.answers[0]);
        gFeedbackState = 0;
        setOut("Solution:\n" + gSQ.explanation);
    });
    gLayout = [qlbl](int w, int h) {
        place(qlbl, S(CX()), S(160), w - S(CX()) - S(20), S(64));
        place(gOut, S(CX()), S(334), w - S(CX()) - S(20), h - S(334) - S(20));
    };
    next();
}

// ---------------------------------------------------------------- CCNA quiz (MCQ)
static vector<int> gMOrder;
static size_t gMPos = 0;
static int gMPerm[4];
static bool gMAns = false, gMExam = false;
static int gMSessOk = 0, gMSessTot = 0;
static vector<int> gMWrong;
static int gMDomOk[7], gMDomTot[7];
static HWND gOpt[4], gMQ, gMScore, gMNext;

static void mcqShow() {
    auto& b = mcqBank();
    if (gMPos >= gMOrder.size()) {
        if (gMExam) {
            std::ostringstream o;
            int pct_ = gMSessTot ? 100 * gMSessOk / gMSessTot : 0;
            o << "EXAM SIMULATION RESULT  -  نتيجة الاختبار التجريبي\n" << string(60, '=') << "\n";
            o << "Score: " << gMSessOk << " / " << gMSessTot << "  =  " << pct_ << "%\n";
            o << (pct_ >= 85 ? "Excellent - you look ready! ممتاز" : pct_ >= 70 ? "Good - review your weak domains. جيد" : "Keep studying - review the explanations below. واصل المذاكرة") << "\n\n";
            o << "By domain:\n";
            for (int d = 1; d <= 6; ++d)
                if (gMDomTot[d]) o << "  " << cc::pad(DOMAINS[d], 36) << gMDomOk[d] << "/" << gMDomTot[d] << "\n";
            if (!gMWrong.empty()) {
                o << "\nReview the questions you missed:\n";
                for (int i : gMWrong)
                    o << "\n- " << b[i].q << "\n  Answer: " << b[i].opt[b[i].correct] << "\n  " << b[i].exp << "\n";
            }
            if (pct_ > geti("examBest", -1)) seti("examBest", pct_);
            saveData();
            setOut(o.str());
            gMExam = false;
        } else setOut("You finished all questions in this set! Press 'New session' to start again.\nخلصت كل الأسئلة - اضغط New session.");
        setText(gMQ, "Session complete.  " + std::to_string(gMSessOk) + " / " + std::to_string(gMSessTot));
        for (auto h : gOpt) { setText(h, ""); EnableWindow(h, FALSE); }
        gMAns = true;
        return;
    }
    const MCQ& q = b[gMOrder[gMPos]];
    for (int i = 0; i < 4; ++i) gMPerm[i] = i;
    std::shuffle(gMPerm, gMPerm + 4, gRng);
    string head = (gMExam ? "[EXAM] " : "") + string("Question ") + std::to_string(gMPos + 1) + " of " + std::to_string(gMOrder.size()) +
                  "   -   " + DOMAINS[q.domain] + "\n\n";
    setText(gMQ, head + q.q);
    const char* L = "ABCD";
    for (int i = 0; i < 4; ++i) {
        setText(gOpt[i], string(1, L[i]) + ")   " + q.opt[gMPerm[i]]);
        EnableWindow(gOpt[i], TRUE);
    }
    setOut(gMExam ? "Exam mode: explanations are shown at the end.  وضع الاختبار: الشرح في النهاية"
                  : "Choose an answer (click or press keys 1-4).  اختر الإجابة");
    gMAns = false;
    setText(gMScore, "Score " + std::to_string(gMSessOk) + " / " + std::to_string(gMSessTot));
}
static void mcqAnswer(int k) {
    if (gMAns || gMPos >= gMOrder.size()) return;
    auto& b = mcqBank();
    int qi = gMOrder[gMPos];
    const MCQ& q = b[qi];
    bool ok = gMPerm[k] == q.correct;
    ++gMSessTot; ++gMDomTot[q.domain];
    addi("mcqTot" + std::to_string(q.domain), 1);
    if (ok) { ++gMSessOk; ++gMDomOk[q.domain]; addi("mcqOk" + std::to_string(q.domain), 1); }
    else gMWrong.push_back(qi);
    saveData();
    const char* L = "ABCD";
    for (int i = 0; i < 4; ++i) {
        if (!gMExam) {
            string mark = gMPerm[i] == q.correct ? "  [CORRECT]" : (i == k ? "  [your answer]" : "");
            setText(gOpt[i], string(1, L[i]) + ")   " + q.opt[gMPerm[i]] + mark);
        }
    }
    if (!gMExam)
        setOut(string(ok ? "Correct!  إجابة صحيحة\n\n" : "Wrong.  إجابة خاطئة\n\n") + "Answer: " + q.opt[q.correct] + "\n\nWhy: " + q.exp +
               "\n\nPress Enter / Next for the next question.");
    else setOut("Answer saved. Press Enter / Next.");
    gMAns = true;
    setText(gMScore, "Score " + std::to_string(gMSessOk) + " / " + std::to_string(gMSessTot));
    SetFocus(gMNext);
}
static void pageMcq() {
    pageHeader("CCNA Quiz", "اختبار CCNA: " + std::to_string(mcqBank().size()) + " سؤال على أقسام الاختبار الستة - تدريب أو محاكاة اختبار");
    vector<string> doms(DOMAINS, DOMAINS + 7);
    HWND dom = combo(0, 92, 270, doms, 1060);
    HWND mode = combo(280, 92, 230, {"Practice (explanations)", "Exam simulation (20 Q)"}, 1062);
    button(520, 90, 130, "New session", 1009, 30);
    gMScore = label(670, 95, 250, 24, "", fUIB);
    gMQ = mk(L"EDIT", L"", ES_MULTILINE | ES_READONLY | WS_VSCROLL, CX(), 134, 860, 96, 0, fQ);
    gSoftSet.insert(gMQ);
    for (int i = 0; i < 4; ++i)
        gOpt[i] = mk(L"BUTTON", L"", BS_PUSHBUTTON | BS_LEFT | BS_MULTILINE | WS_TABSTOP, CX(), 240 + i * 50, 860, 44, 1010 + i);
    gMNext = button(0, 444, 130, "Next  >", 1007, 30, true);
    gOut = outBox(484, false);
    auto start = [dom, mode]() {
        auto& b = mcqBank();
        int d = std::max(0, csel(dom));
        gMOrder.clear();
        for (size_t i = 0; i < b.size(); ++i) if (d == 0 || b[i].domain == d) gMOrder.push_back((int)i);
        std::shuffle(gMOrder.begin(), gMOrder.end(), gRng);
        gMExam = csel(mode) == 1;
        if (gMExam && gMOrder.size() > 20) gMOrder.resize(20);
        gMPos = 0; gMSessOk = gMSessTot = 0; gMWrong.clear();
        for (int i = 0; i < 7; ++i) gMDomOk[i] = gMDomTot[i] = 0;
        mcqShow();
    };
    for (int i = 0; i < 4; ++i) on(1010 + i, 0, [i]() { mcqAnswer(i); });
    auto next = []() {
        if (!gMAns) return;
        if (gMPos < gMOrder.size()) ++gMPos;
        mcqShow();
    };
    on(1007, 0, next);
    on(1009, 0, start);
    on(1060, 1, start);
    on(1062, 1, start);
    gPrimary = next;
    gLayout = [](int w, int h) {
        int ww = w - S(CX()) - S(20);
        place(gMQ, S(CX()), S(134), ww, S(96));
        for (int i = 0; i < 4; ++i) place(gOpt[i], S(CX()), S(240 + i * 50), ww, S(44));
        place(gOut, S(CX()), S(484), ww, h - S(484) - S(20));
    };
    start();
}

// ---------------------------------------------------------------- Flashcards
static vector<int> gCIdx;
static size_t gCPos = 0;
static bool gCBack = false;
static HWND gCInfo;
static void cardRefresh() {
    InvalidateRect(gCard, nullptr, TRUE);
    string known = gData["known"];
    int kn = (int)std::count(known.begin(), known.end(), '1');
    if (gCIdx.empty()) { setText(gCInfo, "No cards"); return; }
    int ci = gCIdx[gCPos];
    bool k = ci < (int)known.size() && known[ci] == '1';
    setText(gCInfo, "Card " + std::to_string(gCPos + 1) + " / " + std::to_string(gCIdx.size()) + (gCBack ? "   -   BACK" : "   -   FRONT") +
                        (k ? "   -   known" : "") + "        Known overall: " + std::to_string(kn) + " / " + std::to_string(cards().size()));
}
static void pageCards() {
    pageHeader("Flashcards", "بطاقات المراجعة: اقرأ الوجه الأمامي، حاول تتذكر، ثم اقلب البطاقة (Enter أو اضغط عليها)");
    vector<string> cats = {"All categories"};
    for (auto& c : cards()) if (std::find(cats.begin(), cats.end(), c.cat) == cats.end()) cats.push_back(c.cat);
    HWND cat = combo(0, 92, 220, cats, 1061);
    button(230, 90, 110, "Shuffle", 1022);
    gCInfo = label(360, 95, 560, 22, "", fUIB);
    gCard = mk(L"STATIC", L"", SS_OWNERDRAW | SS_NOTIFY, CX(), 134, 700, 280, 1070);
    button(0, 430, 110, "<  Prev", 1021);
    button(120, 430, 130, "Flip", 1020, 30, true);
    button(260, 430, 110, "Next  >", 1007);
    button(400, 430, 150, "I knew it", 1023);
    button(560, 430, 150, "Review again", 1024);
    auto load = [cat]() {
        int c = csel(cat);
        string name = c > 0 ? cc::trim(getText(cat)) : "";
        gCIdx.clear();
        for (size_t i = 0; i < cards().size(); ++i) if (c <= 0 || name == cards()[i].cat) gCIdx.push_back((int)i);
        gCPos = 0; gCBack = false;
        cardRefresh();
    };
    on(1061, 1, load);
    on(1022, 0, []() { std::shuffle(gCIdx.begin(), gCIdx.end(), gRng); gCPos = 0; gCBack = false; cardRefresh(); });
    auto flip = []() { gCBack = !gCBack; cardRefresh(); };
    on(1020, 0, flip);
    on(1070, STN_CLICKED, flip);
    gPrimary = flip;
    auto nextc = []() { if (!gCIdx.empty()) { gCPos = (gCPos + 1) % gCIdx.size(); gCBack = false; cardRefresh(); } };
    on(1007, 0, nextc);
    on(1021, 0, []() { if (!gCIdx.empty()) { gCPos = (gCPos + gCIdx.size() - 1) % gCIdx.size(); gCBack = false; cardRefresh(); } });
    auto mark = [nextc](char v) {
        if (gCIdx.empty()) return;
        string& k = gData["known"];
        if (k.size() < cards().size()) k.resize(cards().size(), '0');
        k[gCIdx[gCPos]] = v;
        saveData();
        nextc();
    };
    on(1023, 0, [mark]() { mark('1'); });
    on(1024, 0, [mark]() { mark('0'); });
    gLayout = [](int w, int) { place(gCard, S(CX()), S(134), std::min(w - S(CX()) - S(20), S(900)), S(280)); };
    load();
}
static void drawCard(DRAWITEMSTRUCT* d) {
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    FillRect(dc, &r, brWhite);
    if (gCIdx.empty()) return;
    const Card& c = cards()[gCIdx[gCPos]];
    COLORREF bg = gCBack ? RGB(232, 246, 236) : RGB(236, 244, 255), bd = gCBack ? C_GOOD : C_ACCENT;
    HBRUSH b = CreateSolidBrush(bg);
    HPEN p = CreatePen(PS_SOLID, S(2), bd);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    RoundRect(dc, r.left + S(2), r.top + S(2), r.right - S(2), r.bottom - S(2), S(24), S(24));
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(b); DeleteObject(p);
    SetBkMode(dc, TRANSPARENT);
    SelectObject(dc, fSmall);
    SetTextColor(dc, C_GRAY);
    RECT t = {r.left + S(20), r.top + S(14), r.right - S(20), r.top + S(40)};
    DrawTextW(dc, W(string(c.cat) + (gCBack ? "   -   answer" : "   -   question")).c_str(), -1, &t, DT_LEFT | DT_SINGLELINE);
    SelectObject(dc, fCard);
    SetTextColor(dc, C_TITLE);
    wstring txt = W(gCBack ? c.back : c.front);
    RECT box = {r.left + S(30), r.top + S(40), r.right - S(30), r.bottom - S(40)};
    RECT calc = box;
    DrawTextW(dc, txt.c_str(), -1, &calc, DT_CENTER | DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX);
    int hgt = calc.bottom - calc.top;
    box.top += std::max(0L, (long)((box.bottom - box.top - hgt) / 2));
    DrawTextW(dc, txt.c_str(), -1, &box, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, fSmall);
    SetTextColor(dc, C_GRAY);
    RECT ft = {r.left + S(20), r.bottom - S(34), r.right - S(20), r.bottom - S(10)};
    DrawTextW(dc, gCBack ? L"Did you know it? Click 'I knew it' or 'Review again'" : L"Click the card or press Enter to flip", -1, &ft, DT_CENTER | DT_SINGLELINE);
}

// ---------------------------------------------------------------- Study plan
static vector<int> gPlanMap;
static HWND gPlanInfo;
static void planFill() {
    auto& sp = studyPlan();
    string& p = gData["plan"];
    if (p.size() < sp.size()) p.resize(sp.size(), '0');
    int top = (int)SendMessageW(gList, LB_GETTOPINDEX, 0, 0), sel = (int)SendMessageW(gList, LB_GETCURSEL, 0, 0);
    SendMessageW(gList, LB_RESETCONTENT, 0, 0);
    gPlanMap.clear();
    const int weight[] = {0, 20, 20, 25, 10, 15, 10};
    int last = 0;
    for (size_t i = 0; i < sp.size(); ++i) {
        if (sp[i].domain != last) {
            last = sp[i].domain;
            int t; int d = planDone(last, &t);
            string h = "=====  " + string(DOMAINS[last]) + "   (" + std::to_string(weight[last]) + "% of exam)   " + std::to_string(d) + "/" + std::to_string(t) + "  =====";
            SendMessageW(gList, LB_ADDSTRING, 0, (LPARAM)W(h, false).c_str());
            gPlanMap.push_back(-1);
        }
        string s = string(p[i] == '1' ? "  [X]   " : "  [  ]   ") + sp[i].text;
        SendMessageW(gList, LB_ADDSTRING, 0, (LPARAM)W(s, false).c_str());
        gPlanMap.push_back((int)i);
    }
    SendMessageW(gList, LB_SETTOPINDEX, top, 0);
    if (sel >= 0) SendMessageW(gList, LB_SETCURSEL, sel, 0);
    int t; int d = planDone(0, &t);
    setText(gPlanInfo, "Completed " + std::to_string(d) + " of " + std::to_string(t) + " exam topics  (" + pct(d, t) + ")   -   double-click a topic to tick it");
}
static void pagePlan() {
    pageHeader("Study Plan - CCNA 200-301 exam topics", "خطة المذاكرة: مواضيع الاختبار الرسمية - علّم على كل موضوع تخلصه (دبل كلك)");
    gPlanInfo = label(0, 92, 760, 22, "", fUIB);
    button(770, 88, 150, "Mark / unmark", 1030, 30, true);
    gList = mk(L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_TABSTOP, CX(), 126, 900, 400, 1005, fUI);
    SendMessageW(gList, LB_SETHORIZONTALEXTENT, S(1100), 0);
    auto toggle = []() {
        int i = (int)SendMessageW(gList, LB_GETCURSEL, 0, 0);
        if (i < 0 || i >= (int)gPlanMap.size() || gPlanMap[i] < 0) return;
        string& p = gData["plan"];
        p[gPlanMap[i]] = p[gPlanMap[i]] == '1' ? '0' : '1';
        saveData();
        planFill();
    };
    on(1005, LBN_DBLCLK, toggle);
    on(1030, 0, toggle);
    gPrimary = toggle;
    gLayout = [](int w, int h) { place(gList, S(CX()), S(126), w - S(CX()) - S(20), h - S(126) - S(20)); };
    planFill();
}

// ---------------------------------------------------------------- Progress
static void pageProgress() {
    pageHeader("My Progress", "إحصائياتك: تابع تقدمك واعرف القسم اللي يحتاج تركيز أكثر");
    button(0, 90, 120, "Refresh", 1001);
    button(130, 90, 170, "Reset all progress", 1031);
    gOut = outBox(134);
    auto run = []() {
        setOut(progressText(true) + "\n  Data file: " + U(dataPath()) + "\n");
    };
    on(1001, 0, run);
    on(1031, 0, [run]() {
        if (MessageBoxW(gMain, L"Delete all progress, scores and the study plan?\nهل تريد حذف كل التقدم؟", L"Reset", MB_YESNO | MB_ICONWARNING) == IDYES) {
            string ed = gData["examDate"];
            gData.clear();
            gData["examDate"] = ed;
            gData["lastDay"] = today();
            seti("streak", 1);
            saveData();
            run();
        }
    });
    gPrimary = run;
    gLayout = [](int w, int h) { place(gOut, S(CX()), S(134), w - S(CX()) - S(20), h - S(134) - S(20)); };
    run();
}

// ============================================================ navigation
static void clearPage() {
    for (auto h : gCtl) DestroyWindow(h);
    gCtl.clear();
    gSoftSet.clear();
    gGraySet.clear();
    gHandlers.clear();
    gLayout = nullptr;
    gPrimary = nullptr;
    gOut = gList = gTimerLbl = gFeedback = gCard = nullptr;
    gMQ = gMScore = gMNext = gCInfo = gPlanInfo = nullptr;
    for (auto& o : gOpt) o = nullptr;
    gFeedbackState = 0;
}
static void doLayout() {
    RECT r; GetClientRect(gMain, &r);
    place(gAppTitle, 0, 0, S(NAVW), S(78));
    place(gNav, 0, S(78), S(NAVW), r.bottom - S(78));
    if (gLayout) gLayout(r.right, r.bottom);
}
static void showPage(int idx) {
    if (idx < 0 || idx >= (int)gNavItems.size() || gNavItems[idx].header) return;
    SendMessageW(gMain, WM_SETREDRAW, FALSE, 0);
    clearPage();
    gPage = idx;
    gNavItems[idx].build();
    doLayout();
    SendMessageW(gMain, WM_SETREDRAW, TRUE, 0);
    RedrawWindow(gMain, nullptr, nullptr, RDW_ERASE | RDW_FRAME | RDW_INVALIDATE | RDW_ALLCHILDREN);
}
static void buildNav() {
    auto add = [](const string& l, std::function<void()> f) { gNavItems.push_back({l, false, f}); };
    auto hdr = [](const string& l) { gNavItems.push_back({l, true, nullptr}); };
    hdr("START");
    add("Home   |   الرئيسية", pageHome);
    hdr("TOOLS   |   الأدوات");
    add("Subnet Calculator", pageSubnet);
    add("VLSM Calculator", pageVlsm);
    add("Route Summarization", pageSummary);
    add("Converters & IPv6", pageConvert);
    add("Config Builder", pageConfig);
    hdr("LEARN   |   تعلّم");
    add("Packet Tracer Commands", []() { pageRef("Packet Tracer Commands", "أوامر باكيت ترايسر و Cisco IOS - اختر موضوع أو ابحث عن أي أمر", &gCmdTopics, true); });
    add("Protocols & Concepts", []() { pageRef("Protocols & Concepts", "البروتوكولات: التعريف وطريقة العمل ومثال لكل بروتوكول", &gProtoTopics, true); });
    add("Guided Labs", []() { pageRef("Guided Labs for Packet Tracer", "لابات تطبيقية خطوة بخطوة مع الحل وطريقة التحقق", &gLabTopics, true); });
    add("Troubleshooting", []() { pageRef("Troubleshooting Guides", "دليل حل المشاكل: خطوات منظمة لأشهر الأعطال", &gTroubleTopics, true); });
    add("Glossary EN - AR", pageGlossary);
    add("Cheat Sheets", []() { pageRef("Cheat Sheets", "جداول المراجعة السريعة قبل الاختبار", &gCheatTopics, true); });
    hdr("PRACTICE   |   تدرّب");
    add("Subnetting Practice", pageSubQuiz);
    add("CCNA Quiz", pageMcq);
    add("Flashcards", pageCards);
    hdr("PROGRESS   |   تقدّمي");
    add("Study Plan", pagePlan);
    add("My Progress", pageProgress);
    for (size_t i = 0; i < gNavItems.size(); ++i) SendMessageW(gNav, LB_ADDSTRING, 0, (LPARAM)W(gNavItems[i].label, false).c_str());
}
static void drawNav(DRAWITEMSTRUCT* d) {
    if (d->itemID == (UINT)-1) return;
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    const NavItem& it = gNavItems[d->itemID];
    bool sel = (d->itemState & ODS_SELECTED) && !it.header;
    HBRUSH b = CreateSolidBrush(sel ? C_ACCENT : C_SIDE);
    FillRect(dc, &r, b);
    DeleteObject(b);
    SetBkMode(dc, TRANSPARENT);
    if (it.header) {
        SelectObject(dc, fNavHdr);
        SetTextColor(dc, C_HDR);
        RECT t = {r.left + S(18), r.top + S(10), r.right - S(8), r.bottom};
        DrawTextW(dc, W(it.label, false).c_str(), -1, &t, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    } else {
        if (sel) {
            RECT bar = {r.left, r.top, r.left + S(4), r.bottom};
            HBRUSH wb = CreateSolidBrush(RGB(255, 255, 255));
            FillRect(dc, &bar, wb);
            DeleteObject(wb);
        }
        SelectObject(dc, fNav);
        SetTextColor(dc, sel ? RGB(255, 255, 255) : C_SIDETXT);
        RECT t = {r.left + S(28), r.top, r.right - S(8), r.bottom};
        DrawTextW(dc, W(it.label, false).c_str(), -1, &t, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    }
}

// ============================================================ fonts
static HFONT font(int pt, int weight, const wchar_t* face) {
    return CreateFontW(-MulDiv(pt, gDpi, 72), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
}
static void makeFonts() {
    fUI = font(10, FW_NORMAL, L"Segoe UI");
    fUIB = font(10, FW_SEMIBOLD, L"Segoe UI");
    fSmall = font(9, FW_NORMAL, L"Segoe UI");
    fTitle = font(18, FW_SEMIBOLD, L"Segoe UI");
    fSub = font(10, FW_NORMAL, L"Segoe UI");
    fMono = font(10, FW_NORMAL, L"Consolas");
    fBig = font(34, FW_LIGHT, L"Segoe UI");
    fNav = font(10, FW_NORMAL, L"Segoe UI");
    fNavHdr = font(8, FW_BOLD, L"Segoe UI");
    fCard = font(18, FW_SEMIBOLD, L"Segoe UI");
    fQ = font(12, FW_SEMIBOLD, L"Segoe UI");
    brWhite = CreateSolidBrush(RGB(255, 255, 255));
    brSoft = CreateSolidBrush(C_SOFT);
    brSide = CreateSolidBrush(C_SIDE);
}

// ============================================================ window procedure
static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        gMain = h;
        gAppTitle = CreateWindowExW(0, L"STATIC", L"  CCNA Companion\n  رفيقك في رحلة CCNA", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                    0, 0, S(NAVW), S(78), h, nullptr, gInst, nullptr);
        SendMessageW(gAppTitle, WM_SETFONT, (WPARAM)font(13, FW_SEMIBOLD, L"Segoe UI"), TRUE);
        gNav = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT | WS_VSCROLL,
                               0, S(78), S(NAVW), S(600), h, (HMENU)100, gInst, nullptr);
        buildNav();
        SendMessageW(gNav, LB_SETCURSEL, 1, 0);
        showPage(1);
        SetTimer(h, 1, 1000, nullptr);
        return 0;
    }
    case WM_MEASUREITEM: {
        auto* mi = (MEASUREITEMSTRUCT*)lp;
        if (mi->CtlID == 100) mi->itemHeight = S(34);
        return TRUE;
    }
    case WM_DRAWITEM: {
        auto* d = (DRAWITEMSTRUCT*)lp;
        if (d->CtlID == 100) drawNav(d);
        else if (d->CtlID == 1070) drawCard(d);
        return TRUE;
    }
    case WM_CTLCOLORLISTBOX:
        if ((HWND)lp == gNav) return (LRESULT)brSide;
        break;
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        HWND c = (HWND)lp;
        if (c == gAppTitle) { SetTextColor(dc, RGB(255, 255, 255)); SetBkColor(dc, C_SIDE); return (LRESULT)brSide; }
        if (gSoftSet.count(c)) { SetTextColor(dc, C_TITLE); SetBkColor(dc, C_SOFT); return (LRESULT)brSoft; }
        SetBkColor(dc, RGB(255, 255, 255));
        if (c == gFeedback) SetTextColor(dc, gFeedbackState == 1 ? C_GOOD : gFeedbackState == 2 ? C_BAD : C_TITLE);
        else if (gGraySet.count(c)) SetTextColor(dc, C_GRAY);
        else if (c == gTimerLbl) SetTextColor(dc, gTimerRun ? C_ACCENT : C_TITLE);
        else SetTextColor(dc, C_TITLE);
        return (LRESULT)brWhite;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp), code = HIWORD(wp);
        if (id == 100 && code == LBN_SELCHANGE) {
            int i = (int)SendMessageW(gNav, LB_GETCURSEL, 0, 0);
            if (i >= 0 && gNavItems[i].header) {
                int j = i + 1 < (int)gNavItems.size() ? i + 1 : i - 1;
                if (j == gPage) j = i - 1 >= 0 ? i - 1 : i + 1;
                SendMessageW(gNav, LB_SETCURSEL, j, 0);
                i = j;
            }
            if (i != gPage) showPage(i);
            return 0;
        }
        if (id == IDOK) {
            if (gPrimary) gPrimary();
            return 0;
        }
        if (id == IDCANCEL) return 0;
        auto it = gHandlers.find(((long long)id << 16) | code);
        if (it != gHandlers.end() && it->second) {
            auto f = it->second;   // copy: handler may rebuild the page
            f();
        }
        return 0;
    }
    case WM_TIMER:
        if (gTimerRun) {
            if (--gTimerLeft <= 0) {
                gTimerRun = false;
                addi("studyMin", gTimerLen / 60);
                addi("pomos", 1);
                saveData();
                gTimerLeft = gTimerLen;
                updateTitle();
                if (gPage == 1) showPage(1);
                MessageBeep(MB_ICONINFORMATION);
                FlashWindow(h, TRUE);
                MessageBoxW(h, L"Great job! Session complete - take a 5 minute break.\n\nأحسنت! خلصت جلسة المذاكرة - خذ استراحة 5 دقائق.",
                            L"CCNA Companion", MB_ICONINFORMATION);
            }
            updateTitle();
        }
        return 0;
    case WM_SIZE:
        doLayout();
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = S(1150);
        mm->ptMinTrackSize.y = S(700);
        return 0;
    }
    case WM_KEYDOWN:
        break;
    case WM_DESTROY:
        saveData();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

// ============================================================ entry point
int WINAPI wWinMain(HINSTANCE hi, HINSTANCE, PWSTR, int show) {
    gInst = hi;
    SetProcessDPIAware();
    HDC sdc = GetDC(nullptr);
    gDpi = GetDeviceCaps(sdc, LOGPIXELSY);
    ReleaseDC(nullptr, sdc);
    INITCOMMONCONTROLSEX ic = {sizeof(ic), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&ic);
    makeFonts();
    loadData();
    updateStreak();

    gCmdTopics = commandTopics();
    gProtoTopics = protocolTopics();
    for (auto& t : extraProtocolTopics()) gProtoTopics.push_back(t);
    gLabTopics = labTopics();
    gTroubleTopics = troubleTopics();
    gCheatTopics.push_back({"CIDR / subnet mask table", "\n" + cc::cheatSheet()});
    for (auto& t : gProtoTopics) if (t.title.find("EXAM QUICK") != string::npos) gCheatTopics.push_back(t);
    gCheatTopics.push_back({"How to subnet in your head (fast method)", R"~(
 1. Find the INTERESTING OCTET: the octet where the mask is not 255 or 0.
      /17-/24 -> 3rd octet, /25-/32 -> 4th octet, /9-/16 -> 2nd octet
 2. BLOCK SIZE = 256 - mask value in that octet.
      /26 -> 255.255.255.192 -> 256-192 = 64
 3. NETWORK = the multiple of the block size that is <= the IP's octet.
      192.168.1.130/26 : multiples of 64 -> 0, 64, 128, 192 -> network .128
 4. BROADCAST = next network - 1   -> 192 - 1 = .191
 5. HOSTS = network+1 ... broadcast-1 -> .129 - .190   (2^6 - 2 = 62 hosts)

 Example 2: 172.16.45.10/20 -> mask 255.255.240.0 -> 3rd octet, block 16
      multiples of 16: ... 32, 48 -> 45 falls in 32
      network 172.16.32.0  broadcast 172.16.47.255  hosts .32.1 - .47.254

 Number of hosts needed -> prefix:
      need H hosts -> smallest n with 2^n - 2 >= H -> prefix = 32 - n
 Number of subnets needed -> borrowed bits:
      need N subnets -> smallest b with 2^b >= N -> new prefix = old + b
)~"});
    gCheatTopics.push_back({"IPv6 quick reference", R"~(
 Size 128 bits = 8 hextets x 16 bits, hex digits.
 Shorten: drop leading zeros in each hextet; replace ONE run of zero hextets with ::
   2001:0DB8:0000:0000:0000:FF00:0042:8329  ->  2001:db8::ff00:42:8329
 Types:
   2000::/3   global unicast (public)       FE80::/10  link-local (always present)
   FC00::/7   unique local (private, FD..)   FF00::/8   multicast
   ::1        loopback                       ::         unspecified
   FF02::1 all nodes   FF02::2 all routers   FF02::1:FFxx:xxxx solicited-node
 Typical: /48 site, /64 subnet (64-bit interface ID)
 Interface ID: EUI-64 (MAC + FFFE + flip 7th bit) or random (privacy)
 Address assignment:  SLAAC (RA A=1) | stateless DHCPv6 (O=1) | stateful DHCPv6 (M=1)
 NDP (ICMPv6): RS 133, RA 134, NS 135, NA 136, Redirect 137, DAD uses NS
 Commands: ipv6 unicast-routing | ipv6 address X/64 [eui-64] | ipv6 route ::/0 next-hop
)~"});

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = brWhite;
    wc.lpszClassName = L"CCNACompanionWnd";
    wc.hIcon = LoadIconW(hi, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    RegisterClassExW(&wc);

    RECT wa; SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int w = std::min<int>(S(1340), wa.right - wa.left), hh = std::min<int>(S(880), wa.bottom - wa.top);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"CCNA Companion", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                              wa.left + (wa.right - wa.left - w) / 2, wa.top + (wa.bottom - wa.top - hh) / 2, w, hh,
                              nullptr, nullptr, hi, nullptr);
    ShowWindow(hw, show);
    UpdateWindow(hw);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        // number keys 1-4 answer quiz questions
        if (msg.message == WM_CHAR && gOpt[0] && IsWindow(gOpt[0]) && gMQ && IsWindow(gMQ) &&
            msg.wParam >= L'1' && msg.wParam <= L'4') {
            wchar_t cls[32]; GetClassNameW(GetFocus(), cls, 32);
            if (wcscmp(cls, L"Edit") != 0) { mcqAnswer((int)(msg.wParam - L'1')); continue; }
        }
        if (msg.message == WM_KEYDOWN && msg.wParam == 'A' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            wchar_t cls[32]; GetClassNameW(GetFocus(), cls, 32);
            if (wcscmp(cls, L"Edit") == 0) { SendMessageW(GetFocus(), EM_SETSEL, 0, -1); continue; }
        }
        if (!IsDialogMessageW(gMain, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}
