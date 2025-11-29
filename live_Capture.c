#include <stdio.h>
#include <time.h>
#include <pcap.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>


void print_packet_info(const u_char *packet, struct pcap_pkthdr packet_header) {

	printf("Packet captured ..................\n");
	printf("Timestamp : %ld.%06ld \n", packet_header.ts.tv_sec, packet_header.ts.tv_usec);
	printf("Packet length : %d bytes. \n", packet_header.len);
	printf("First byte : ");
	for(int i = 0; i < 20 && i < packet_header.len; i++) {
	
		printf("%02x ", packet[i]);
	}

	printf("\n");
}


int main() {


	pcap_if_t *device;
	pcap_if_t *alldevs;
	char error_buffer[PCAP_ERRBUF_SIZE];
	pcap_t *handle;
	const u_char *packet;
	struct pcap_pkthdr packet_header;
	int promiscuous = 1;
	int timeout_limit = 100000;


	if(pcap_findalldevs(&alldevs, error_buffer) == -1) {
	
		printf("Error finding devices %s. \n", error_buffer);
		return 1;

	}

	if(alldevs == NULL) {
	
		printf("No devices found .\n");
		return 1;

	}

	device = alldevs;
	printf("Using device %s .\n", device->name);

	handle = pcap_open_live(device->name, BUFSIZ, promiscuous, timeout_limit, error_buffer);

	if(!handle) {
	
	
		printf("Error opening device : %s .\n", error_buffer);
		pcap_freealldevs(alldevs);
		return 1;

	}

	packet = pcap_next(handle, &packet_header);

	if(packet == NULL) {
	
		printf("No packed received (timeout). \n");
		return 2;

	}

	print_packet_info(packet, packet_header);
	pcap_freealldevs(alldevs);
	pcap_close(handle);
	



	return 0;
}
