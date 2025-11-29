#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>



int main() {


	pcap_if_t *alldevs;
	pcap_if_t *device;
	char errbuf[PCAP_ERRBUF_SIZE];


	if(pcap_findalldevs(&alldevs, errbuf) == -1) {
	
		fprintf(stderr, "Error finiding devices %s .\n", errbuf);
		return 1;
	}

	if(alldevs == NULL) {
	
		printf("No device found .\n");
		return 1;

	}

	// PRINT THE DEFAULT DEVICE	
	device = alldevs;
	printf("Default device : %s .\n", device->name);

	if(device->description) {
	
		printf("Description : %s .\n", device->description);


	}

	// PRINT ALL DEVICES
	/*while(device != NULL) {
	
		printf("Name : %s .\n", device->name);
		printf("Description : %s. \n", device->description);
		device = device->next;
	}*/

	pcap_freealldevs(alldevs);


	return 0;
}
