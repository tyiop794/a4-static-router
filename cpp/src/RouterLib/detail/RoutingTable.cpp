#include "RoutingTable.h"

#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <spdlog/spdlog.h>
#include <unordered_map>
#include <array>
#include <bit>
#include <cstdint>

static uint32_t key(uint32_t addr, int len) {
        return len == 0 ? 0 : addr >> (32 - len);
}

struct Route {
    uint32_t gateway;
    std::string iface;
};

class HashLPM {
    public:
        std::array<std::unordered_map<uint32_t, RoutingEntry>, 33> tables_;
        uint64_t present_ = 0;
        void insert(uint32_t prefix, int len, RoutingEntry r) {
            tables_[len][key(prefix, len)] = r;
            present_ |= (1ull << len);
        }

        const RoutingEntry* lookup(uint32_t addr) const {
            uint64_t mask = present_;
            while (mask) {
                int len = 63 - std::countl_zero(mask);   // highest set bit = longest length
                auto& t = tables_[len];
                auto it = t.find(key(addr, len));
                if (it != t.end()) return &it->second;
                mask &= ~(1ull << len);                  // try the next shorter length
            }
            return nullptr;
        }

        bool erase(uint32_t prefix, int len) {
            bool removed = tables_[len].erase(key(prefix, len)) > 0;
            if (tables_[len].empty()) present_ &= ~(1ull << len);
            return removed;
        }

};

std::optional<int> mask_to_len(uint32_t mask) {
    int len = std::popcount(mask);
    // Rebuild the canonical mask for this length and compare.
    uint32_t expected = len ? (~0u << (32 - len)) : 0;
    if (mask != expected) return std::nullopt;   // e.g. 255.0.255.0 is invalid
    return len;
}


bool add_route(HashLPM& t, const RoutingEntry& e) {
    //ntohl i think to fix error?, can revert if not fixed

    auto len = mask_to_len(ntohl(e.mask));
    if (!len) return false;                        // reject bad mask
    t.insert(ntohl(e.dest), *len, e);
    return true;
}

RoutingTable::RoutingTable(const std::filesystem::path& routingTablePath) {
    if (!std::filesystem::exists(routingTablePath)) {
        throw std::runtime_error("Routing table file does not exist");
    }

    std::ifstream file(routingTablePath);
    if (!file.is_open()) {
        throw std::runtime_error("Failed to open routing table file");
    }

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) {
            continue;
        }

        std::istringstream iss(line);
        std::string dest, gateway, mask, iface;
        iss >> dest >> gateway >> mask >> iface;

        uint32_t dest_ip, gateway_ip, subnet_mask;

        if (inet_pton(AF_INET, dest.c_str(), &dest_ip) != 1 ||
            inet_pton(AF_INET, gateway.c_str(), &gateway_ip) != 1 ||
            inet_pton(AF_INET, mask.c_str(), &subnet_mask) != 1) {
            spdlog::error("Invalid IP address format in routing table file: {}", line);
            throw std::runtime_error("Invalid IP address format in routing table file");
            }

        routingEntries.push_back({dest_ip, gateway_ip, subnet_mask, iface});
    }
}

std::optional<RoutingEntry> RoutingTable::getRoutingEntry(ip_addr ip) {
    // TODO: Your code below
    HashLPM t;
    std::unordered_map<int, uint32_t> entry_map{};
    for (auto& r : this->routingEntries) {
        add_route(t, r);
    }

    //i think ntohl fixes the error here
    const RoutingEntry* r = t.lookup(ntohl(ip));
    if (r) {
        return *r;
    }else {
        return {};
    }
    //return routingEntries[0]; // Placeholder
}

RoutingInterface RoutingTable::getRoutingInterface(const std::string& iface) {
    return routingInterfaces.at(iface);
}

void RoutingTable::setRoutingInterface(const std::string& iface, const mac_addr& mac, const ip_addr& ip) {
    routingInterfaces[iface] = {iface, mac, ip};
}

const std::unordered_map<std::string, RoutingInterface>& RoutingTable::getRoutingInterfaces() const
{
    return routingInterfaces;
}
