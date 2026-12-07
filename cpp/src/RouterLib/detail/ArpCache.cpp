#include "ArpCache.h"

#include <thread>
#include <cstring>
#include <spdlog/spdlog.h>

#include "protocol.h"
#include "utils.h"

Packet build_arp_request(mac_addr &mac,
                           uint32_t my_ip,
                           uint32_t target_ip,
                           unsigned int *len) {
    *len = sizeof(sr_ethernet_hdr_t) + sizeof(sr_arp_hdr_t);
    std::vector<uint8_t> buf;
    buf.reserve(*len);
    //uint8_t *buf = (uint8_t *)calloc(1, *len);

    sr_ethernet_hdr_t *eth = (sr_ethernet_hdr_t *)buf.data();
    sr_arp_hdr_t *arp = (sr_arp_hdr_t *)(buf.data() + sizeof(sr_ethernet_hdr_t));

    // Ethernet header
    memset(eth->ether_dhost, 0xff, 6);
    memcpy(eth->ether_shost, mac.data(), 6);
    eth->ether_type = htons(ethertype_arp);

    // ARP header
    arp->ar_hrd = htons(arp_hrd_ethernet);
    arp->ar_pro = htons(ethertype_ip);
    arp->ar_hln = 6;
    arp->ar_pln = 4;
    arp->ar_op = htons(arp_op_request);
    memcpy(arp->ar_sha, mac.data(), 6);
    arp->ar_sip = my_ip;
    memset(arp->ar_tha, 0, 6);
    arp->ar_tip = target_ip;

    return buf;
}

ArpCache::ArpCache(
    std::chrono::milliseconds entryTimeout, 
    std::chrono::milliseconds tickInterval, 
    std::chrono::milliseconds resendInterval,
    std::shared_ptr<IPacketSender> packetSender, 
    std::shared_ptr<IRoutingTable> routingTable)
: entryTimeout(entryTimeout)
, tickInterval(tickInterval)
, resendInterval(resendInterval)
, packetSender(std::move(packetSender))
, routingTable(std::move(routingTable)) {
    thread = std::make_unique<std::thread>(&ArpCache::loop, this);
}

ArpCache::~ArpCache() {
    shutdown = true;
    if (thread && thread->joinable()) {
        thread->join();
    }
}

void ArpCache::loop() {
    while (!shutdown) {
        tick();
        std::this_thread::sleep_for(tickInterval);
    }
}

void ArpCache::tick() {
    std::unique_lock lock(mutex);
    // TODO: Your code here
    // check to see if cache has been updated with pending ip addresses?
    for (auto &[ip, pending] : this->waiting) {
        auto entry = this->getEntry(ip);
        // if we now have the entry, send the packets out
        if (entry) {
            // fill in the packet with the new MAC address
            // this is handled by the static router
            for (auto &packet : pending.packets) {
                sr_ethernet_hdr_t *eth = reinterpret_cast<sr_ethernet_hdr_t*>(packet.data());
                
                RoutingInterface riface = routingTable->getRoutingInterface(pending.iface);
                memcpy(eth->ether_dhost, (*entry).data(), 6);
                memcpy(eth->ether_shost, &riface.mac, 6); 
                packetSender->sendPacket(packet, pending.iface);
            }
        }else {
            // didn't find the entry; go ahead and resend
            if (std::chrono::steady_clock::now() - this->waiting[ip].req_sent > this->resendInterval) {
                RoutingInterface ri = routingTable->getRoutingInterface(pending.iface);
                unsigned int len;
                Packet req = build_arp_request(ri.mac, ri.ip, ip, &len);
                packetSender->sendPacket(req, pending.iface);
                this->waiting[ip].num_reqs++;
                if (this->waiting[ip].num_reqs == 7) {
                    // ICMP destination host unreachable send
                }
            }
            //this->waiting[ip].num_reqs++;
        }
    }


    // TODO: Your code should end here

    // Remove entries that have been in the cache for too long
    std::erase_if(entries, [this](const auto& entry) {
        //return std::chrono::steady_clock::now() - entry.second.timeAdded >= entryTimeout;
        return std::chrono::steady_clock::now() - entry.timeAdded >= entryTimeout;
    });
}

void ArpCache::addEntry(uint32_t ip, const mac_addr& mac) {
    std::unique_lock lock(mutex);

    // TODO: Your code below
    ArpEntry e;
    e.mac = mac;
    e.timeAdded = std::chrono::steady_clock::now();
    this->entries[ip] = e;
}

std::optional<mac_addr> ArpCache::getEntry(uint32_t ip) {
    std::unique_lock lock(mutex);

    // TODO: Your code below
    if (entries.find(ip) != entries.end()) {
        return entries[ip].mac;
    }

    return std::nullopt; // Placeholder
}

void ArpCache::queuePacket(uint32_t ip, const Packet& packet, const std::string& iface) {
    std::unique_lock lock(mutex);

    if (this->waiting.find(ip) == this->waiting.end()) {
        // create entry here
        this->waiting[ip] = {};
        this->waiting[ip].iface = iface;

        sr_arp_hdr_t header;
        // TODO: we also need to send ARP request
        // how to do this?
        // we have to send request to every interface?
        RoutingInterface ri = routingTable->getRoutingInterface(iface);
        unsigned int len;
        Packet req = build_arp_request(ri.mac, ri.ip, ip, &len);
        packetSender->sendPacket(req, iface);
        this->waiting[ip].num_reqs++;
        this->waiting[ip].req_sent = std::chrono::steady_clock::now();
        
    }
    this->waiting[ip].packets.push_back(packet);
    //this->waiting[ip].push_back(Pending{packet, iface});
}
