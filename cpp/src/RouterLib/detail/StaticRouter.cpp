#include "StaticRouter.h"

#include <spdlog/spdlog.h>
#include <cstring>

#include "protocol.h"
#include "utils.h"

StaticRouter::StaticRouter(
    std::unique_ptr<ArpCache> arpCache, 
    std::shared_ptr<IRoutingTable> routingTable,
    std::shared_ptr<IPacketSender> packetSender)
    : routingTable(routingTable)
    , packetSender(packetSender)
    , arpCache(std::move(arpCache))
{
}

// forwards packets based on static routing table
void StaticRouter::handlePacket(std::vector<uint8_t> packet, std::string iface)
{
    std::unique_lock lock(mutex);

    if (packet.size() < sizeof(sr_ethernet_hdr_t))
    {
        spdlog::error("Packet is too small to contain an Ethernet header.");
        return;
    }

    // TODO: Your code below
    // verify the checksum of the packet
    // must grab the header somehow


    //std::memcpy(&header, packet.data(), sizeof header);
    //
    // get the ip header

    sr_ip_hdr_t *ip_header = reinterpret_cast<sr_ip_hdr_t*>(packet.data());
    // verify checksum of packet
    if (cksum(packet.data(), packet.size()) != ip_header->ip_sum) {
        spdlog::error("Packet's checksum is invalid; packet is corrupt");
        return;
    }

    // decrement ttl
    // TODO: must check whether TTL is 0 or has just become 0
    if (ip_header->ip_ttl == 0) return;
    ip_header->ip_ttl--;
    if (ip_header->ip_ttl == 0) return;

    // recompute checksum based on new header
    ip_header->ip_sum = cksum(packet.data(), packet.size());

    // determine longest prefix match
    auto e = this->routingTable->getRoutingEntry(ip_header->ip_dst);

    RoutingEntry entry;
    if (e) {
        entry = *e;
    }else {
        // couldn't find valid entry?
        // send a message?
    }

    // but suppose we did find an entry
    // check ARP cache for next-hop MAC address
    auto arpentry = this->arpCache->getEntry(entry.dest);


    if (arpentry) {
        // send to MAC address
    }else {
        // send request for next-hop IP
    }

}
