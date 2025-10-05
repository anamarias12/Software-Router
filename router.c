#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>

struct route_table_entry *get_best_route_entry_linear(struct route_table_entry *route_table, int len_route_table, uint32_t dest_addr) {
    struct route_table_entry *best_route = NULL;

    for (int i = 0; i < len_route_table; i++) {
        // check the prefix match
        if ((ntohl(route_table[i].mask) & ntohl(dest_addr)) == ntohl(route_table[i].prefix)) {
            // update best route if a longer prefix is found
            if (best_route == NULL || ntohl(route_table[i].mask) > ntohl(best_route->mask)) {
                best_route = &route_table[i];
            }
        }
    }

    return best_route;
}

struct arp_table_entry *get_arp_entry(struct arp_table_entry *arp_table, int size_arp_table, uint32_t dest_ip) {
	for (int i = 0; i < size_arp_table; i++) {
        if (arp_table[i].ip == dest_ip) {
            return &arp_table[i];
        }
    }
    return NULL;
}

void arp_request(uint32_t dest_ip, int interface) {
	char buf[MAX_PACKET_LEN];
	struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
	struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));

	//fill ethernet header
	memset(eth_hdr->ethr_dhost, 0xFF, 6); // broadcast
	get_interface_mac(interface, eth_hdr->ethr_shost);
	eth_hdr->ethr_type = htons(0x0806); //ARP

	//fill arp header
	arp_hdr->hw_type = htons(1); //ethernet
	arp_hdr->proto_type = htons(0x0800); // IPv4
	arp_hdr->hw_len = 6;
	arp_hdr->proto_len = 4;
	arp_hdr->opcode = htons(1); // arp request
	// inet_pton
	get_interface_mac(interface, arp_hdr->shwa);
	inet_pton(AF_INET, get_interface_ip(interface), &(arp_hdr->sprotoa));
	memset(arp_hdr->thwa, 0, 6); // taget MAC unknown
	arp_hdr->tprotoa = dest_ip;

	//sent arp req
	send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
}

void icmp_message(uint8_t *buf, uint8_t type, uint8_t code, int interface) {
	// aux headers
	char icmp_buf[MAX_PACKET_LEN];
    struct ether_hdr *eth_hdr = (struct ether_hdr *)icmp_buf;
    struct ip_hdr *ip_hdr = (struct ip_hdr *)(icmp_buf + sizeof(struct ether_hdr));
    struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(icmp_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

	// original headers
	struct ether_hdr *orig_eth_hdr = (struct ether_hdr *)buf;
	struct ip_hdr *orig_ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

    // ethernet header
    memcpy(eth_hdr->ethr_dhost, orig_eth_hdr->ethr_dhost, 6);
    memcpy(eth_hdr->ethr_shost, orig_eth_hdr->ethr_shost, 6);
    eth_hdr->ethr_type = htons(0x0800); // IPv4

    // ip header
    ip_hdr->ihl = 5;
    ip_hdr->ver = 4;
    ip_hdr->tos = 0;
    ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr));
    ip_hdr->id = htons(4);
    ip_hdr->frag = 0;
    ip_hdr->ttl = 64;
    ip_hdr->proto = 1;
    ip_hdr->checksum = 0;
    ip_hdr->checksum = checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr));
	ip_hdr->source_addr = orig_ip_hdr->source_addr;
    ip_hdr->dest_addr = orig_ip_hdr->dest_addr;

    // icmp header
    icmp_hdr->mtype = type;
    icmp_hdr->mcode = code;
    icmp_hdr->check = 0;
	icmp_hdr->check = checksum((uint16_t *)icmp_hdr, sizeof(struct icmp_hdr));

    // copy original IP header and first 8 bytes of payload
    memcpy((uint8_t *)icmp_hdr + sizeof(struct icmp_hdr), orig_ip_hdr, sizeof(struct ip_hdr));

    // send ICMP packet
    send_to_link(sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr), (char *)icmp_buf, interface);
}

int main(int argc, char *argv[])
{
	// allocate rtable and return its size, also populates it
	struct route_table_entry *rtable = malloc(sizeof(struct route_table_entry) * 80000);
	int size_rtable = read_rtable(argv[1] , rtable);

	// allocate arp table and return its size, also populates it
	struct arp_table_entry *arp_table = malloc(sizeof(struct arp_table_entry) * 10);
	int size_arp_table = parse_arp_table("arp_table.txt", arp_table);

	queue packet_queue = create_queue();

	char buf[MAX_PACKET_LEN];
	// buf contains the bytes of a packet (dest mac + source mac + ethertype)

	// Do not modify this line
	init(argv + 2, argc - 2);

	while (1) {

		size_t interface;
		size_t len;

		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

    // TODO: Implement the router forwarding logic

	// extract the ethernet header and determine the type of the payload
	struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

	// convert to host byte order and get the ether type
	uint16_t eth_type = ntohs(eth_hdr->ethr_type);

	if (eth_type == 0x0800) {
		// extract the ipv4 header
		struct ip_hdr *ip_header = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

		struct icmp_hdr *icmp_header = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
		// handle icmp message
		if(ip_header->dest_addr == inet_addr(get_interface_ip(i)) && icmp_header->mcode == 0 && icmp_header->mtype == 8) {
			icmp_message((uint8_t *)buf, 0, 0, interface);
			continue;
		}

		// verify checksum
		if( checksum((uint16_t *)ip_header, sizeof(struct ip_hdr)) != 0 ) {
			fprintf(stderr, "Wrong checksum! Dropped packet.\n");
			continue;
		}

		// routing table lookup
		struct route_table_entry *best_route = get_best_route_entry_linear(rtable, size_rtable, ip_header->dest_addr);

		if (!best_route) {
			fprintf(stderr, "ICMP Destination Unreachable!\n");
			icmp_message((uint8_t *)buf, 3, 0, interface);
			continue;
		}

		// verify ttl
		if (ip_header->ttl <= 1) {
			fprintf(stderr, "ICMP Time Exceeded!");
			icmp_message((uint8_t *)buf, 11, 0, interface);
			continue;
		}

		// decrement ttl + checksum update
		ip_header->ttl--;
		ip_header->checksum = 0;
		ip_header->checksum = checksum((uint16_t *)ip_header, sizeof(struct ip_hdr));

		// ethernet header source address is the mac of best_route
		get_interface_mac(best_route->interface, eth_hdr->ethr_shost);

		// find arp entry of best route in the arp table
		struct arp_table_entry *arp_best_route = get_arp_entry(arp_table, size_arp_table, best_route->next_hop);
		if (!arp_best_route) {
			arp_request(best_route->next_hop, interface);
			fprintf(stderr, "ARP request sent. Dropping packet for now.\n");
			continue;
		} else {
			// ethernet header destination address is the mac of arp_best_route
			memcpy(eth_hdr->ethr_dhost, arp_best_route->mac, 6);
			// send packet to next hop
			send_to_link(len, buf, interface);
		}

	} else if (eth_type == 0x0806) {
		// handle arp packets
	} else {
		// drop unsupported packets
		continue;
	}

    /* Note that packets received are in network order,
		any header field which has more than 1 byte will need to be conerted to
		host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
		sending a packet on the link, */


	}

	free(rtable);
	free(arp_table);
}