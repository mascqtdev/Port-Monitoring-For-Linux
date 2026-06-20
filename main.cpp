#include <iostream>
#include <thread>
#include <chrono>
#include "PortMonitor.h"

int main() {
    int userChoose;
    std::cout << "Please select protocol (1-TCP  2-UDP  3-Both): ";
    std::cin >> userChoose;

    if (userChoose < 1 || userChoose > 3) return 1;

    while (true) {
        // پاک کردن صفحه کنسول در لینوکس
        std::cout << "\033[2J\033[1;1H" << std::flush;
        std::cout << "Linux Real-time Port Monitoring... [Ctrl+C to Exit]\n\n";

        PortMonitor monitor(userChoose);
        monitor.Display();

        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    return 0;
}
