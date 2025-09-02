#include "IPHeader.h"
#include <winsock2.h>
#include <stdexcept>
#include <iostream>

IPHeader::IPHeader(const std::vector<uint8_t>& buffer, int nReceived) : ipData(65535) {
    try {
        std::vector<uint8_t> tempBuffer(buffer.begin(), buffer.begin() + nReceived);
        uint8_t* data = tempBuffer.data();

        uint8_t byVersionAndHeaderLength = data[0];
        differentiatedServices = data[1];
        totalLength = ntohs(*(uint16_t*)(data + 2));
        identification = ntohs(*(uint16_t*)(data + 4));
        uint16_t flagsAndOffset = ntohs(*(uint16_t*)(data + 6));
        ttl = data[8];
        protocol = data[9];
        ipChecksum = ntohs(*(int16_t*)(data + 10));
        sourceIPAddress = *(uint32_t*)(data + 12);
        destinationIPAddress = *(uint32_t*)(data + 16);

        headerLength = ExtractIPHeaderLength(byVersionAndHeaderLength);
        DF_Flag = GetBit(flagsAndOffset, 14);
        MF_Flag = GetBit(flagsAndOffset, 13);
        offset = GetFromBits(flagsAndOffset, 4);

        if (totalLength >= headerLength) {
            std::copy(buffer.begin() + headerLength, buffer.begin() + totalLength, ipData.begin());

            if (protocol == 6) {
                sourcePort = ntohs(*(uint16_t*)(ipData.data()));
                destinationPort = ntohs(*(uint16_t*)(ipData.data() + 2));
                sequenceNumber = ntohl(*(uint32_t*)(ipData.data() + 4));
                acknowledgmentNumber = ntohl(*(uint32_t*)(ipData.data() + 8));
                uint16_t dataOffsetAndFlags = ntohs(*(uint16_t*)(ipData.data() + 12));
                windowSize = ntohs(*(uint16_t*)(ipData.data() + 14));
                tcpUdpChecksum = ntohs(*(int16_t*)(ipData.data() + 16));
                urgentPoint = ntohs(*(uint16_t*)(ipData.data() + 18));

                tcpHeaderLength = ExtractTCPHeaderLength(dataOffsetAndFlags);
                FIN_Flag = GetBit(dataOffsetAndFlags, 0);
                SYN_Flag = GetBit(dataOffsetAndFlags, 1);
                RST_Flag = GetBit(dataOffsetAndFlags, 2);
                PSH_Flag = GetBit(dataOffsetAndFlags, 3);
                ACK_Flag = GetBit(dataOffsetAndFlags, 4);
                URG_Flag = GetBit(dataOffsetAndFlags, 5);
                ECE_Flag = GetBit(dataOffsetAndFlags, 6);
                CWR_Flag = GetBit(dataOffsetAndFlags, 7);
                NS_Flag = GetBit(dataOffsetAndFlags, 8);
            }
            else if (protocol == 17) {
                sourcePort = ntohs(*(uint16_t*)(ipData.data()));
                destinationPort = ntohs(*(uint16_t*)(ipData.data() + 2));
                datagramLength = ntohs(*(uint16_t*)(ipData.data() + 4));
                tcpUdpChecksum = ntohs(*(int16_t*)(ipData.data() + 6));
            }
        }
    }
    catch (const std::exception& ex) {
        std::cerr << "Error in IPHeader: " << ex.what() << std::endl;
    }
}

std::string IPHeader::ParseIP(uint32_t ip) const {
    uint8_t* bytes = (uint8_t*)&ip;
    return std::to_string(bytes[0]) + "." + std::to_string(bytes[1]) + "." +
        std::to_string(bytes[2]) + "." + std::to_string(bytes[3]);
}

std::string IPHeader::ProtocolType(uint8_t protocol) const {
    if (protocol == 6) return "TCP";
    if (protocol == 17) return "UDP";
    return "Unknown";
}

bool IPHeader::GetBit(uint16_t bits, int offset) const {
    return (bits & (1 << offset)) != 0;
}

uint16_t IPHeader::GetFromBits(uint16_t bits, int offset) const {
    return (bits << (offset - 1)) >> (offset - 1);
}

uint8_t IPHeader::ExtractIPHeaderLength(uint8_t bits) const {
    bits = (bits << 4) >> 4;
    return bits * 4;
}

uint16_t IPHeader::ExtractTCPHeaderLength(uint16_t bits) const {
    return (bits >> 12) * 4;
}