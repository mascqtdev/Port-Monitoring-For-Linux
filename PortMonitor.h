#ifndef PORTMONITOR_H
#define PORTMONITOR_H

#include <string>
#include <vector>
#include <map>

class PortMonitor {
public:
    explicit PortMonitor(int numberOfProtocol);
    ~PortMonitor();
    void Display();

private:
    int m_NumberOfProtocol;
    
    void ParseNetFile(const std::string& filepath, const std::string& protocol, const std::map<std::string, std::pair<std::string, std::string>>& inodeMap);
    std::map<std::string, std::pair<std::string, std::string>> BuildInodeMap();
    std::string HexToIPAndPort(const std::string& hexStr, int& port);
    std::string GetTcpStateString(const std::string& stateHex);
};

#endif
