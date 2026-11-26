package com.networkmonitor;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import java.util.List;
import java.util.Scanner;

public class NetworkMonitorApp {

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        TrafficAnalyzer analyzer = new TrafficAnalyzer();

        try {
            // Step 1: Find all available network interfaces (Wi-Fi, Ethernet, etc.)
            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();

            if (allDevs == null || allDevs.isEmpty()) {
                System.out.println("No network interfaces found! Make sure Npcap is installed.");
                return;
            }

            System.out.println("=== Available Network Interfaces ===");
            for (int i = 0; i < allDevs.size(); i++) {
                PcapNetworkInterface dev = allDevs.get(i);
                System.out.printf("[%d] %s (%s)%n", i, dev.getName(),
                        dev.getDescription() != null ? dev.getDescription() : "No description");
            }

            // Step 2: Ask user to select the active interface (usually Wi-Fi or Ethernet)
            System.out.print("\nEnter the number of the interface to monitor: ");
            int choice = scanner.nextInt();
            PcapNetworkInterface selectedDevice = allDevs.get(choice);

            System.out.print("How many packets do you want to capture? (e.g., 100): ");
            int maxPackets = scanner.nextInt();

            // Step 3: Open the network card in Promiscuous Mode
            int snapshotLength = 65536; // Capture full packet
            int timeout = 50; // 50 milliseconds timeout
            PcapHandle handle = selectedDevice.openLive(
                    snapshotLength,
                    PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                    timeout);

            System.out.println("\nStarting live capture on: " + selectedDevice.getDescription());
            System.out.println("Open a browser or ping a website to generate traffic...\n");

            // Step 4: Packet Listener - runs every time a packet hits the network card
            PacketListener listener = packet -> {
                // Check if the packet contains an IPv4 header
                IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
                if (ipV4Packet != null) {
                    String srcIp = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
                    String dstIp = ipV4Packet.getHeader().getDstAddr().getHostAddress();
                    String protocol = "OTHER";
                    int srcPort = 0;
                    int dstPort = 0;

                    // Inspect Transport Layer Protocol (TCP, UDP, or ICMP)
                    if (packet.contains(TcpPacket.class)) {
                        TcpPacket tcp = packet.get(TcpPacket.class);
                        srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                        dstPort = tcp.getHeader().getDstPort().valueAsInt();
                        protocol = identifyAppProtocol(srcPort, dstPort, "TCP");

                    } else if (packet.contains(UdpPacket.class)) {
                        UdpPacket udp = packet.get(UdpPacket.class);
                        srcPort = udp.getHeader().getSrcPort().valueAsInt();
                        dstPort = udp.getHeader().getDstPort().valueAsInt();
                        protocol = identifyAppProtocol(srcPort, dstPort, "UDP");

                    } else if (packet.contains(IcmpV4CommonPacket.class)) {
                        protocol = "ICMP"; // Used by 'ping' command
                    }

                    // Create PacketInfo object and send to Analyzer
                    PacketInfo info = new PacketInfo(srcIp, dstIp, protocol, srcPort, dstPort, packet.length());
                    analyzer.analyzePacket(info);
                }
            };

            // Step 5: Start the capture loop
            handle.loop(maxPackets, listener);

            // Step 6: Clean up and generate analysis reports
            handle.close();
            analyzer.printSummaryReport();
            analyzer.exportToCSV("traffic_report.csv");

        } catch (Exception e) {
            System.err.println("Error occurred: " + e.getMessage());
            e.printStackTrace();
        } finally {
            scanner.close();
        }
    }

    // Helper method to identify common Application Layer protocols using Port
    // Numbers
    private static String identifyAppProtocol(int srcPort, int dstPort, String transport) {
        if (srcPort == 80 || dstPort == 80)
            return "HTTP";
        if (srcPort == 443 || dstPort == 443)
            return "HTTPS";
        if (srcPort == 53 || dstPort == 53)
            return "DNS";
        return transport; // Default back to TCP or UDP
    }
}