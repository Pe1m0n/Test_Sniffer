#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h> // Äëÿ SIO_RCVALL
#include <iostream>
#include <queue>
#include <string>
#include <fstream>
#include <vector>
#include <thread>
#include <mutex>
#include "IPHeader.h"

#pragma comment(lib, "Ws2_32.lib")

std::queue<IPHeader> headersQueue;
SOCKET mainSocket;
bool isReaded = false;
std::vector<uint8_t> byteData(65535);
std::mutex queueMutex;

std::string HeaderToString(const IPHeader& header);
void Receive(SOCKET socket, std::vector<uint8_t>& buffer);
void ListenHeaders(int nReceived, const std::vector<uint8_t>& byteData);

std::string HeaderToString(const IPHeader& header) {
    std::string ss = "\n=======================================================================";
    ss += "\nIP request from " + header.ParseIP(header.sourceIPAddress) + " to " + header.ParseIP(header.destinationIPAddress);
    ss += "\n\r Header length: " + std::to_string(header.headerLength);
    ss += "\n\r ServicesType: " + std::to_string(header.differentiatedServices);
    ss += "\n\r Total length: " + std::to_string(header.totalLength);
    ss += "\n\r Identificator: " + std::to_string(header.identification);
    ss += "\n\r Flags: DF: " + std::to_string(header.DF_Flag) + "     MF: " + std::to_string(header.MF_Flag);
    ss += "\n\r Fragment Offset: " + std::to_string(header.offset);
    ss += "\n\r TTL: " + std::to_string(header.ttl);
    ss += "\n\r Protocol Type: " + header.ProtocolType(header.protocol);
    ss += "\n\r Header Checksum: " + std::to_string(header.ipChecksum);

    if (header.protocol == 6) {
        ss += "\n\rIP request contains TCP with header like:";
        ss += "\n\r     Source Port: " + std::to_string(header.sourcePort);
        ss += "\n\r     Destination Port: " + std::to_string(header.destinationPort);
        ss += "\n\r     Sequence Number: " + std::to_string(header.sequenceNumber);
        ss += "\n\r     Acknowledgment Number: " + std::to_string(header.acknowledgmentNumber);
        ss += "\n\r     Data Offset: " + std::to_string(header.tcpHeaderLength);
        ss += "\n\r     Flags: "
            + std::string("\n           NS  : ") + std::to_string(header.NS_Flag)
            + "           CWR : " + std::to_string(header.CWR_Flag)
            + "\n           ECE : " + std::to_string(header.ECE_Flag)
            + "           URG : " + std::to_string(header.URG_Flag)
            + "\n           ACK : " + std::to_string(header.ACK_Flag)
            + "           PSH : " + std::to_string(header.PSH_Flag)
            + "\n           RST : " + std::to_string(header.RST_Flag)
            + "           SYN : " + std::to_string(header.SYN_Flag)
            + "\n           FIN : " + std::to_string(header.FIN_Flag);
        ss += "\n\r Window size: " + std::to_string(header.windowSize);
        ss += "\n\r Checksum: " + std::to_string(header.tcpUdpChecksum);
        ss += "\n\r Urgent Point: " + std::to_string(header.urgentPoint);
    }
    else if (header.protocol == 17) {
        ss += "\n\rIP request contains UDP with header like:";
        ss += "\n\r     Source Port: " + std::to_string(header.sourcePort);
        ss += "\n\r     Destination Port: " + std::to_string(header.destinationPort);
        ss += "\n\r     Datagram Length: " + std::to_string(header.datagramLength);
        ss += "\n\r     Checksum: " + std::to_string(header.tcpUdpChecksum);
    }
    return ss;
}

void Receive(SOCKET socket, std::vector<uint8_t>& buffer) {
    sockaddr_in from;
    int fromLen = sizeof(from);
    int nReceived = recvfrom(socket, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0, (sockaddr*)&from, &fromLen);
    if (nReceived == SOCKET_ERROR) {
        std::cerr << "Receive error: " << WSAGetLastError() << std::endl;
        return;
    }

    ListenHeaders(nReceived, buffer);

    while (!isReaded) {}
    isReaded = false;
    buffer.assign(65535, 0);
    Receive(socket, buffer);
}

void ListenHeaders(int nReceived, const std::vector<uint8_t>& byteData) {
    std::vector<uint8_t> byteBuffer = byteData;
    isReaded = true;

    IPHeader ipHeader(byteBuffer, nReceived);
    if (ipHeader.headerLength > 0) {
        std::lock_guard<std::mutex> lock(queueMutex);
        headersQueue.push(ipHeader);
    }
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Usage: " << argv[0] << " <ip> <output_file>" << std::endl;
        return 1;
    }

    std::string ip = argv[1];
    std::string path = argv[2];

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed: " << WSAGetLastError() << std::endl;
        return 1;
    }

    mainSocket = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (mainSocket == INVALID_SOCKET) {
        std::cerr << "Socket creation failed: " << WSAGetLastError() << std::endl;
        std::cout << "Try running the application as administrator" << std::endl;
        WSACleanup();
        return 1;
    }

    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "Invalid IP address: " << ip << std::endl;
        closesocket(mainSocket);
        WSACleanup();
        return 1;
    }

    if (bind(mainSocket, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        std::cerr << "Bind failed: " << WSAGetLastError() << std::endl;
        closesocket(mainSocket);
        WSACleanup();
        return 1;
    }

    DWORD one = RCVALL_ON;
    DWORD bytesReturned;
    if (WSAIoctl(mainSocket, SIO_RCVALL, &one, sizeof(one), nullptr, 0, &bytesReturned, nullptr, nullptr) == SOCKET_ERROR) {
        std::cerr << "WSAIoctl failed: " << WSAGetLastError() << std::endl;
        closesocket(mainSocket);
        WSACleanup();
        return 1;
    }

    std::thread receiveThread(Receive, mainSocket, std::ref(byteData));

    const int FileWriteBuffer = 10;
    while (true) {
        if (headersQueue.size() > FileWriteBuffer) {
            std::string ss;
            for (int i = 0; i < FileWriteBuffer && !headersQueue.empty(); ++i) {
                ss += HeaderToString(headersQueue.front());
                headersQueue.pop();
            }
            std::ofstream file(path, std::ios::app);
            file << ss;
            file.close();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    closesocket(mainSocket);
    WSACleanup();
    return 0;
}