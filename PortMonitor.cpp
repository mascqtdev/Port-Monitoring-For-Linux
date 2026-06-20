#include "PortMonitor.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <pwd.h>

PortMonitor::PortMonitor(int numberOfProtocol) : m_NumberOfProtocol(numberOfProtocol) {}
PortMonitor::~PortMonitor() = default;

// تبدیل آدرس‌های هگزادسیمال لینوکس به آی‌پي و پورت خوانا
std::string PortMonitor::HexToIPAndPort(const std::string& hexStr, int& port) {
    std::string ipHex = hexStr.substr(0, 8);
    std::string portHex = hexStr.substr(9);

    // تبدیل پورت از هگز به عدد
    std::stringstream ssPort;
    ssPort << std::hex << portHex;
    ssPort >> port;

    // تبدیل آی‌پي (لینوکس آی‌پي را به صورت Little Endian ذخیره می‌کند)
    unsigned int ipValue;
    std::stringstream ssIp;
    ssIp << std::hex << ipHex;
    ssIp >> ipValue;

    int ip1 = (ipValue & 0xFF);
    int ip2 = ((ipValue >> 8) & 0xFF);
    int ip3 = ((ipValue >> 16) & 0xFF);
    int ip4 = ((ipValue >> 24) & 0xFF);

    return std::to_string(ip1) + "." + std::to_string(ip2) + "." + std::to_string(ip3) + "." + std::to_string(ip4);
}

// ساخت یک مپ از Inode شبکه به مشخصات پروسس
// لینوکس اتصالات شبکه را از طریق شناسه عددی به نام Inode به پروسس‌ها وصل می‌کند
std::map<std::string, std::pair<std::string, std::string>> PortMonitor::BuildInodeMap() {
    std::map<std::string, std::pair<std::string, std::string>> inodeMap;
    DIR* procDir = opendir("/proc");
    if (!procDir) return inodeMap;

    struct dirent* entry;
    while ((entry = readdir(procDir))) {
        // فقط پوشه‌هایی که نامشان عدد است (PIDها)
        if (entry->d_type == DT_DIR && isdigit(entry->d_name[0])) {
            std::string pid = entry->d_name;
            std::string fdDirPath = "/proc/" + pid + "/fd";
            DIR* fdDir = opendir(fdDirPath.c_str());
            if (!fdDir) continue;

            // پیدا کردن صاحب فرآیند (Username)
            struct stat statBuf;
            std::string commPath = "/proc/" + pid + "/comm";
            std::ifstream commFile(commPath);
            std::string procName;
            std::getline(commFile, procName);

            if (stat(commPath.c_str(), &statBuf) == 0) {
                struct passwd* pw = getpwuid(statBuf.st_uid);
                std::string username = pw ? pw->pw_name : "unknown";

                // چرخیدن در داخل دسکریپتورهای فایل (fd) برای پیدا کردن سوکت‌ها
                struct dirent* fdEntry;
                while ((fdEntry = readdir(fdDir))) {
                    if (fdEntry->d_name[0] == '.') continue;
                    std::string linkPath = fdDirPath + "/" + fdEntry->d_name;
                    char linkVal[1024];
                    ssize_t len = readlink(linkPath.c_str(), linkVal, sizeof(linkVal) - 1);
                    if (len != -1) {
                        linkVal[len] = '\0';
                        std::string linkStr(linkVal);
                        // اگر لینک به یک سوکت اشاره می‌کرد: socket:[12345]
                        if (linkStr.find("socket:[") == 0) {
                            std::string inode = linkStr.substr(8, linkStr.length() - 9);
                            inodeMap[inode] = std::make_pair(procName + " (PID: " + pid + ")", username);
                        }
                    }
                }
            }
            closedir(fdDir);
        }
    }
    closedir(procDir);
    return inodeMap;
}

void PortMonitor::ParseNetFile(const std::string& filepath, const std::string& protocol, const std::map<std::string, std::pair<std::string, std::string>>& inodeMap) {
    std::ifstream file(filepath);
    if (!file.is_open()) return;

    std::string line;
    std::getline(file, line); // خط اول هدر است، آن را رد می‌کنیم

    while (std::getline(file, line)) {
        std::stringstream ss(line);
        std::string slot, localAddr, remoteAddr, state, tx_rx, tr_tm, retrsm, uid, timeout, inode;
        ss >> slot >> localAddr >> remoteAddr >> state >> tx_rx >> tr_tm >> retrsm >> uid >> timeout >> inode;

        if (localAddr.empty()) continue;

        int port = 0;
        std::string ip = HexToIPAndPort(localAddr, port);
        std::string stateStr = (protocol == "TCP") ? GetTcpStateString(state) : "---";

        std::string appName = "Unknown Process";
        std::string username = "Unknown User";

        auto it = inodeMap.find(inode);
        if (it != inodeMap.end()) {
            appName = it->second.first;
            username = it->second.second;
        }

        std::cout << std::left << std::setw(10) << protocol
                  << std::setw(18) << ip
                  << std::setw(10) << port
                  << std::setw(22) << stateStr
                  << std::setw(30) << appName
                  << username << "\n";
    }
}

void PortMonitor::Display() {
    auto inodeMap = BuildInodeMap();

    std::cout << std::left << std::setw(10) << "Protocol" << std::setw(18) << "Local IP" << std::setw(10) << "Port" 
              << std::setw(22) << "State" << std::setw(30) << "Application (PID)" << "User Owner\n";
    std::cout << "-------------------------------------------------------------------------------------------------------------------\n";

    if (m_NumberOfProtocol == 1 || m_NumberOfProtocol == 3) {
        ParseNetFile("/proc/net/tcp", "TCP", inodeMap);
    }
    if (m_NumberOfProtocol == 2 || m_NumberOfProtocol == 3) {
        ParseNetFile("/proc/net/udp", "UDP", inodeMap);
    }
}

std::string PortMonitor::GetTcpStateString(const std::string& stateHex) {
    if (stateHex == "01") return "ESTABLISHED";
    if (stateHex == "02") return "SYN_SENT";
    if (stateHex == "03") return "SYN_RECV";
    if (stateHex == "04") return "FIN_WAIT1";
    if (stateHex == "05") return "FIN_WAIT2";
    if (stateHex == "06") return "TIME_WAIT";
    if (stateHex == "07") return "CLOSE";
    if (stateHex == "08") return "CLOSE_WAIT";
    if (stateHex == "09") return "LAST_ACK";
    if (stateHex == "0A") return "LISTEN";
    if (stateHex == "0B") return "CLOSING";
    return "UNKNOWN";
}
