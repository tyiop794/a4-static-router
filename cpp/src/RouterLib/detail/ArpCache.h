#ifndef ARPCACHE_H
#define ARPCACHE_H

#include <chrono>
#include <unordered_map>
#include <thread>
#include <optional>
#include <memory>
#include <mutex>
#include <atomic>

#include "IPacketSender.h"
#include "RouterTypes.h"
#include "IRoutingTable.h"

struct ArpSend{
    uint32_t ip;
    std::string iface;
};

struct ArpEntry {
    std::chrono::steady_clock::time_point timeAdded;
    mac_addr mac;
    // TODO: Fill in this struct... and maybe add more structs
};

struct Pending {
    Packet packet;
    std::string iface;
    int ttl = 8; //if this becomes 0 then drop
    std::chrono::steady_clock::time_point sentTime;
};

class ArpCache {
public:
    ArpCache(
        std::chrono::milliseconds entryTimeout,
        std::chrono::milliseconds tickInterval,
        std::chrono::milliseconds resendInterval,
        std::shared_ptr<IPacketSender> packetSender, 
        std::shared_ptr<IRoutingTable> routingTable);

    ~ArpCache();

    //std::unordered_map<ip_addr, ArpEntry> entries{};
    std::unordered_map<ip_addr, std::vector<Pending>> waiting{};
    void tick();

    void addEntry(uint32_t ip, const mac_addr& mac);

    std::optional<mac_addr> getEntry(uint32_t ip);

    void queuePacket(uint32_t ip, const Packet& packet, const std::string& iface);

    void sendArp(uint32_t ip, const std::string& iface);

    void sendIcmp(Packet& packet, uint32_t type, uint32_t code);

private:
    void loop();

    std::chrono::milliseconds entryTimeout;
    std::chrono::milliseconds tickInterval;
    std::chrono::milliseconds resendInterval;

    std::unique_ptr<std::thread> thread;
    std::atomic<bool> shutdown = false;

    std::mutex mutex;
    std::shared_ptr<IPacketSender> packetSender;
    std::shared_ptr<IRoutingTable> routingTable;

    std::unordered_map<ip_addr, ArpEntry> entries;
};



#endif //ARPCACHE_H
