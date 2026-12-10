#include "StaticRouter.h"

#include <spdlog/spdlog.h>
#include <cstring>
#include <utility>
#include <algorithm>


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

    /*sr_ip_hdr_t *ip_header = reinterpret_cast<sr_ip_hdr_t*>(packet.data());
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
    }*/

    //i think the above draft is wrong because it reads at byte 0, checksums whole frame, and if lookup is empty it reads entry.dest, should be using entry.gateway for nexthop

    //easier way will be to check if ethheader, then use the handling below
    //either call the doarp function or the doipv4 function

    sr_ethernet_hdr_t ethhead{};

    std::memcpy(&ethhead, packet.data(), sizeof(ethhead));

    const auto ethtype = ntohs(ethhead.ether_type);

    //if arp then doarp, if ip then ipv4

    if (ethtype == ethertype_arp) {
        doArp(packet, iface);
    }

    if (ethtype == ethertype_ip) {
        //havent implemented ipv4 yet, but similar manner to arp
        doipv4(std::move(packet), iface);
    }

}

void StaticRouter::doArp(const Packet& packet, const std::string& inter) {
    //ethernets size + frame size

    auto ethsize = sizeof(sr_ethernet_hdr);

    //frame should be eth + srarphd
    auto framesize = ethsize + sizeof(sr_arp_hdr);

    //if frames larger, return

    if (packet.size() < framesize) {
        return;//early
    }

    sr_arp_hdr_t times{};

    //memory copy
    int mem = 0;
    bool donemem = false;

    std::memcpy(&times, packet.data() + ethsize, sizeof(times));

    //tranfer to ntoh, op hrd pro

    auto op = ntohs(times.ar_op);
    auto hrd = ntohs(times.ar_hrd);
    auto pro = ntohs(times.ar_pro);

    bool cond = (times.ar_sha[0] & 0x01) != 0;


    if (pro != ethertype_ip || hrd != arp_hrd_ethernet) {
        return;
    }
    if (op != arp_op_request && op != arp_op_reply) {
        return;
    }


    // if (op != arp_op_request || pro != ethertype_ip || hrd != arp_hrd_ethernet) {
    //     return;
    // }

    //size, cond

    if (cond || times.ar_hln != ETHER_ADDR_LEN || times.ar_pln != sizeof(ip_addr)) {
        return;
    }

    //interfaces and incoming

    const auto& face = routingTable->getRoutingInterfaces();

    const auto allin = face.find(inter);

    if (allin == face.end() || times.ar_tip != allin->second.ip) {
        return;
    }

    if (op == arp_op_reply) {
        mac_addr mac;
        std::memcpy(mac.data(), times.ar_sha, ETHER_ADDR_LEN);
        arpCache->addEntry(times.ar_sip, mac);
        return;
    }

    donemem = true;
    mem = 1;

    const auto& rface = allin->second;

    sr_ethernet_hdr_t repeth{};

    repeth.ether_type = htons(ethertype_arp);
    //set eth type
    //memcpy

    std::memcpy(repeth.ether_dhost, times.ar_sha, ETHER_ADDR_LEN);
    std::memcpy(repeth.ether_shost, rface.mac.data(), ETHER_ADDR_LEN);

    //use the eth again, ipv4

    sr_arp_hdr_t nextarp = times;
    auto newop = htons(arp_op_reply);
    nextarp.ar_op = newop;

    //set sip, tip then memcpy

    nextarp.ar_sip = rface.ip;
    nextarp.ar_tip = times.ar_sip;

    std::memcpy(nextarp.ar_sha, rface.mac.data(), ETHER_ADDR_LEN);
    std::memcpy(nextarp.ar_tha, times.ar_sha, ETHER_ADDR_LEN);

    auto newarp = nextarp;

    auto newsha = nextarp.ar_sha;
    auto newtha = nextarp.ar_tha;

    //create packet, memcpy then packetsend

    Packet saverep(framesize);

    //cp memcpy

    std::memcpy(saverep.data(), &repeth, sizeof(repeth));
    //sec memcpy

    auto repethsize = sizeof(repeth);
    auto rfacemac = rface.mac.data();

    std::memcpy(saverep.data() + ethsize, &nextarp, sizeof(nextarp));

    //send packet using saverep, inter
    packetSender->sendPacket(std::move(saverep), inter);

}

void StaticRouter::doipv4(Packet packet, const std::string& inter) {
    auto ethsize = sizeof(sr_ethernet_hdr_t);
    auto ipsize = sizeof(sr_ip_hdr_t);

    //defined size

    //check if the packet is less than both

    if (packet.size() < ethsize + ipsize) {
        return;
    }

    sr_ip_hdr_t ips{};

    //memcpy
    std::memcpy(&ips, packet.data() + ethsize, ipsize);

    auto iplength = ntohs(ips.ip_len);
    auto previp = ipsize;
    auto ethprev = ethsize;

    //early checks

    if (ips.ip_v != 4 || ips.ip_hl != 5 || iplength < ipsize) {
        return;
    }

    if (iplength > packet.size() - ethsize || ips.ip_ttl == 0) {
        return;
    }

    //check for cksum != checksum

    if (cksum(&ips, ipsize) != 0xffff) {
        return;
    }

    sr_ethernet_hdr_t testeth{};
    std::memcpy(&testeth, packet.data(), ethsize);

    auto& ifaces = routingTable->getRoutingInterfaces();
    auto req = 8;
    auto reply = 0;

    //incoming inter

    auto inway = ifaces.find(inter);

    if (inway == ifaces.end()){
        return;
    }

    //can use bool w any of

    bool routing = std::any_of(ifaces.begin(), ifaces.end(), [&ips](const auto& curr) {return curr.second.ip == ips.ip_dst;});

    if (!routing) {
        if(ips.ip_ttl <= 1){
            arpCache->sendIcmp(packet, 11, 0);
            return;
        }
        auto e = routingTable->getRoutingEntry(ips.ip_dst);
        if(!e){
            arpCache->sendIcmp(packet, 3, 0);
            return;
        }

        ips.ip_ttl--;
        ips.ip_sum = 0;
        ips.ip_sum = cksum(&ips, ipsize);
        memcpy(packet.data() + ethsize, &ips, ipsize);

        RoutingInterface face = routingTable->getRoutingInterface(e->iface);
        uint32_t nextip;
        if(e->gateway == 0){
            nextip = ips.ip_dst;
        }else{
            nextip = e->gateway;
        }

        sr_ethernet_hdr_t ethhead{};
        std::memcpy(&ethhead.ether_shost, face.mac.data(), ETHER_ADDR_LEN);
        ethhead.ether_type = htons(ethertype_ip);

        std::optional<mac_addr> nextmac = arpCache->getEntry(nextip);
        if (nextmac) {
            std::memcpy(ethhead.ether_dhost, nextmac->data(), ETHER_ADDR_LEN);
            std::memcpy(packet.data(), &ethhead, ethsize);
            packetSender->sendPacket(std::move(packet), e->iface);
        } else {
            std::memcpy(packet.data(), &ethhead, ethsize);
            arpCache->queuePacket(nextip, packet, e->iface);
        }
        return;
    }

    //i think rest error checks are inway ifaces.end, ips, ntohsips.ip_off

    if (ips.ip_p != ip_protocol_icmp) {
        if(ips.ip_p == ip_protocol_tcp || ips.ip_p == ip_protocol_udp){
            arpCache->sendIcmp(packet, 3, 3);
        }
        return;
    }

    //correct check, routing = forrouter

    //iplength - ipsize check

    if (iplength - ipsize < sizeof(sr_icmp_hdr_t) + 2 * sizeof(u_int16_t)) {
        return;
    }

    if ((ntohs(ips.ip_off) & (IP_MF | IP_OFFMASK)) != 0) {
        return;
    }

    auto* icmp = packet.data() + ethsize + ipsize;
    //icmpoffset is ethsize + ipsize

    sr_icmp_hdr_t cmphead{};
    auto cmpsize = ethsize;
    

    std::memcpy(&cmphead, icmp, sizeof(cmphead));
    cmpsize += ipsize;

    //error check

    if (cmphead.icmp_type != req) {
        return;
    }

    auto tempy = static_cast<int>(iplength - ipsize);

    //i think this fixes echo test
    if (cmphead.icmp_code != 0 || cksum(icmp, tempy) != 0xffff) {
        return;
    }

    auto currsource = ips.ip_src;
    ips.ip_src = ips.ip_dst;
    ips.ip_dst = currsource;
    ips.ip_ttl = INIT_TTL;
    ips.ip_sum = 0;
    ips.ip_sum = cksum(&ips, ipsize);
    memcpy(packet.data() + ethsize, &ips, ipsize);

    //imcp header change
    cmphead.icmp_type = 0;
    //reply is 0

    cmphead.icmp_sum = 0;
    std::memcpy(icmp, &cmphead, sizeof(cmphead));
    cmphead.icmp_sum = cksum(icmp, static_cast<int>(iplength - ipsize));
    std::memcpy(icmp, &cmphead, sizeof(cmphead));

    auto e = routingTable->getRoutingEntry(ips.ip_dst);
    if(!e){
        return;
    }

    RoutingInterface face = routingTable->getRoutingInterface(e->iface);
    uint32_t nextip;
    if(e->gateway == 0){
        nextip = ips.ip_dst;
    }else{
        nextip = e->gateway;
    }

    sr_ethernet_hdr_t ethhead{};
    std::memcpy(&ethhead.ether_shost, face.mac.data(), ETHER_ADDR_LEN);
    ethhead.ether_type = htons(ethertype_ip);

    std::optional<mac_addr> nextmac = arpCache->getEntry(nextip);
    if (nextmac) {
        std::memcpy(ethhead.ether_dhost, nextmac->data(), ETHER_ADDR_LEN);
        std::memcpy(packet.data(), &ethhead, ethsize);
        packetSender->sendPacket(std::move(packet), e->iface);
    }else if (e->iface == inter && e->gateway == 0){
        std::memcpy(ethhead.ether_dhost, testeth.ether_shost, ETHER_ADDR_LEN);
        std::memcpy(packet.data(), &ethhead, ethsize);
        packetSender->sendPacket(std::move(packet), e->iface);
    } else {
        std::memcpy(packet.data(), &ethhead, ethsize);
        arpCache->queuePacket(nextip, packet, e->iface);
    }
}
