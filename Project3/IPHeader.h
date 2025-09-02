#ifndef IP_HEADER_H
#define IP_HEADER_H

#include <vector>
#include <string>
#include <cstdint>

class IPHeader {
public:
    uint8_t differentiatedServices;
    uint16_t totalLength;
    uint16_t identification;
    uint8_t ttl;
    uint8_t protocol;
    int16_t ipChecksum;
    uint32_t sourceIPAddress;
    uint32_t destinationIPAddress;
    uint8_t headerLength;
    bool DF_Flag;
    bool MF_Flag;
    uint16_t offset;

    uint16_t sourcePort;
    uint16_t destinationPort;
    uint32_t sequenceNumber;
    uint32_t acknowledgmentNumber;
    uint16_t tcpHeaderLength;
    bool NS_Flag;
    bool CWR_Flag;
    bool ECE_Flag;
    bool URG_Flag;
    bool ACK_Flag;
    bool PSH_Flag;
    bool RST_Flag;
    bool SYN_Flag;
    bool FIN_Flag;
    uint16_t windowSize;
    int16_t tcpUdpChecksum;
    uint16_t urgentPoint;
    uint16_t datagramLength;

    IPHeader(const std::vector<uint8_t>& buffer, int nReceived);

    std::string ParseIP(uint32_t ip) const;
    std::string ProtocolType(uint8_t protocol) const;

private:
    std::vector<uint8_t> ipData;
    bool GetBit(uint16_t bits, int offset) const;
    uint16_t GetFromBits(uint16_t bits, int offset) const;
    uint8_t ExtractIPHeaderLength(uint8_t bits) const;
    uint16_t ExtractTCPHeaderLength(uint16_t bits) const;
};

#endif