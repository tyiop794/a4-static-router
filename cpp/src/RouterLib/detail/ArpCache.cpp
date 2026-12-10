#include "ArpCache.h"
#include "StaticRouter.h"

#include <thread>
#include <cstring>
#include <spdlog/spdlog.h>
#include <algorithm>

#include "protocol.h"
#include "utils.h"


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


void ArpCache::sendArp(uint32_t ip, const std::string& iface){

    RoutingInterface ifaceInfo = routingTable->getRoutingInterface(iface);

    Packet arp(sizeof(sr_ethernet_hdr) + sizeof(sr_arp_hdr));

    sr_ethernet_hdr_t ethHdr{};

    std::memset(ethHdr.ether_dhost, 0xff, ETHER_ADDR_LEN);
    std::memcpy(ethHdr.ether_shost, ifaceInfo.mac.data(), ETHER_ADDR_LEN);
    ethHdr.ether_type = htons(ethertype_arp);

    sr_arp_hdr arpHdr{};
    arpHdr.ar_hrd = htons(arp_hrd_ethernet);
    arpHdr.ar_pro = htons(ethertype_ip);
    arpHdr.ar_hln = ETHER_ADDR_LEN;
    arpHdr.ar_pln = sizeof(uint32_t);
    arpHdr.ar_op = htons(arp_op_request);
    std::memcpy(arpHdr.ar_sha, ifaceInfo.mac.data(), ETHER_ADDR_LEN);
    arpHdr.ar_sip = ifaceInfo.ip;
    std::memset(arpHdr.ar_tha, 0x00, ETHER_ADDR_LEN);
    arpHdr.ar_tip = ip;

    std::memcpy(arp.data(), &ethHdr, sizeof(sr_ethernet_hdr_t));
    std::memcpy(arp.data() + sizeof(sr_ethernet_hdr_t), &arpHdr, sizeof(sr_arp_hdr_t));

    packetSender->sendPacket(arp, iface);
}

void ArpCache::sendIcmp(Packet& packet, uint32_t type, uint32_t code){

    if(packet.size() < sizeof(sr_ethernet_hdr) + sizeof(sr_ip_hdr)){
        return;
    }
    sr_ip_hdr packetIp{};
    memcpy(&packetIp, packet.data() + sizeof(sr_ethernet_hdr), sizeof(sr_ip_hdr));

    std::optional<RoutingEntry> route = routingTable->getRoutingEntry(packetIp.ip_src);
    if (!route.has_value()) {
        return;
    }

    sr_icmp_t3_hdr_t icmpHdr{};
    icmpHdr.icmp_type = type;
    icmpHdr.icmp_code = code;
    icmpHdr.icmp_sum = 0;
    icmpHdr.unused = 0;
    icmpHdr.next_mtu = 0;
    uint32_t diff = packet.size() - sizeof(sr_ethernet_hdr);
    memcpy(icmpHdr.data, packet.data() + sizeof(sr_ethernet_hdr), std::min(diff, uint32_t(ICMP_DATA_SIZE)));
    icmpHdr.icmp_sum = cksum(&icmpHdr, sizeof(sr_icmp_t3_hdr));

    sr_ip_hdr_t ipHdr{};
    ipHdr.ip_v = 4;
    ipHdr.ip_hl = 5;
    ipHdr.ip_tos = 0;
    ipHdr.ip_len = htons(sizeof(sr_ip_hdr_t) + sizeof(sr_icmp_t3_hdr_t));
    ipHdr.ip_id = 0;
    ipHdr.ip_off = htons(IP_DF);
    ipHdr.ip_ttl = 64;
    ipHdr.ip_p = ip_protocol_icmp;
    ipHdr.ip_sum = 0;
    if(type == 3 && code == 3){
        ipHdr.ip_src = packetIp.ip_dst;
    }else{
        ipHdr.ip_src = routingTable->getRoutingInterface(route->iface).ip;
    }
    ipHdr.ip_dst = packetIp.ip_src;
    ipHdr.ip_sum = cksum(&ipHdr, sizeof(sr_ip_hdr));

    RoutingInterface outIface = routingTable->getRoutingInterface(route->iface);
    uint32_t nextHopIp;
    if(route->gateway == 0){
        nextHopIp = packetIp.ip_src;
    }else{
        nextHopIp = route->gateway;
    }
    Packet sending(sizeof(sr_ethernet_hdr) + sizeof(sr_ip_hdr) + sizeof(sr_icmp_t3_hdr));
    memcpy(sending.data() + sizeof(sr_ethernet_hdr), &ipHdr, sizeof(sr_ip_hdr));
    memcpy(sending.data() + sizeof(sr_ethernet_hdr) + sizeof(sr_ip_hdr), &icmpHdr, sizeof(sr_icmp_t3_hdr));

    sr_ethernet_hdr ethHdr{};
    memcpy(ethHdr.ether_shost, outIface.mac.data(), ETHER_ADDR_LEN);
    ethHdr.ether_type = htons(ethertype_ip);

    std::optional<mac_addr> nextHopMac = getEntry(nextHopIp);
    if (nextHopMac.has_value()) {
        memcpy(ethHdr.ether_dhost, nextHopMac->data(), ETHER_ADDR_LEN);
        memcpy(sending.data(), &ethHdr, sizeof(sr_ethernet_hdr));
        packetSender->sendPacket(sending, route->iface);
    } else {
        memcpy(sending.data(), &ethHdr, sizeof(sr_ethernet_hdr));
        queuePacket(nextHopIp, sending, route->iface);
    }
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
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
    // TODO: Your code here
    // check to see if cache has been updated with pending ip addresses?
    std::vector<Pending> dropping;
    std::vector<ArpSend> sending;

    for(auto it = waiting.begin(); it != waiting.end();){
        uint32_t ip = it->first;
        std::vector<Pending>& waiting_vec = it->second;

        if(waiting_vec.empty()){
            it = waiting.erase(it);
            continue;
        }   
        Pending& looking = waiting_vec.front();
        if(now - looking.sentTime >= resendInterval){
            looking.ttl--;
            looking.sentTime = now;

            if(looking.ttl == 0){//drop packet
                for(size_t i = 0; i < waiting_vec.size(); ++i){
                    dropping.push_back(waiting_vec[i]);
                }
                it = waiting.erase(it);
                continue;
            }else{
                sending.push_back(ArpSend{ip, looking.iface});
            }
        }
        ++it;
    }

    // TODO: Your code should end here

    // Remove entries that have been in the cache for too long
    std::erase_if(entries, [this, now](const auto& entry) {
        return now - entry.second.timeAdded >= entryTimeout;
        //the above one should be correct? return std::chrono::steady_clock::now() - entry.timeAdded >= entryTimeout;
    });
    lock.unlock();

    for(size_t i = 0; i < sending.size(); ++i){
        sendArp(sending[i].ip, sending[i].iface);
    }

    for(size_t i = 0; i < dropping.size(); ++i){
        sendIcmp(dropping[i].packet, 3, 1);
    }
}

void ArpCache::addEntry(uint32_t ip, const mac_addr& mac) {
    std::unique_lock lock(mutex);

    // TODO: Your code below
    ArpEntry e;
    e.mac = mac;
    e.timeAdded = std::chrono::steady_clock::now();
    this->entries[ip] = e;
    std::vector<Pending> sending;
    auto it = waiting.find(ip);
    if(it != waiting.end()){
        sending = it->second;
        waiting.erase(it);
    }
    lock.unlock();
    for(size_t i = 0; i < sending.size(); ++i){
        Packet& packet = sending[i].packet;
        if(packet.size() < sizeof(sr_ethernet_hdr)){
            continue;
        }
        RoutingInterface outIface = routingTable->getRoutingInterface(sending[i].iface);
        sr_ethernet_hdr ethHdr{};
        memcpy(ethHdr.ether_dhost, mac.data(), ETHER_ADDR_LEN);
        memcpy(ethHdr.ether_shost, outIface.mac.data(), ETHER_ADDR_LEN);
        ethHdr.ether_type = htons(ethertype_ip);

        memcpy(packet.data(), &ethHdr, sizeof(sr_ethernet_hdr));
        packetSender->sendPacket(packet, sending[i].iface);
    }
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
    std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

    if (this->waiting.find(ip) == this->waiting.end()) { //ip not in map
        // create entry here
        this->waiting[ip] = {};
        this->waiting[ip].push_back(Pending{packet, iface, 7, now});
        lock.unlock();
        sendArp(ip, iface);
    }else{ //another arp request for this ip exists
        this->waiting[ip].push_back(Pending{packet, iface, 8, now});
    }
}
