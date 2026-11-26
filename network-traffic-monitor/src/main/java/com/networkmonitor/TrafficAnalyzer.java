package com.networkmonitor;

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class TrafficAnalyzer {
    private List<PacketInfo> capturedPackets = new ArrayList<>();
    private Map<String, Integer> protocolCounts = new HashMap<>();
    private Map<String, Integer> sourceIpFrequency = new HashMap<>();
    private long totalBytesTransferred = 0;

    private static final int ALERT_THRESHOLD = 50;

    // Returns true if a security alert was triggered by this packet
    public synchronized boolean analyzePacket(PacketInfo info) {
        capturedPackets.add(info);
        totalBytesTransferred += info.getLength();

        String proto = info.getProtocol();
        protocolCounts.put(proto, protocolCounts.getOrDefault(proto, 0) + 1);

        String srcIp = info.getSourceIp();
        int count = sourceIpFrequency.getOrDefault(srcIp, 0) + 1;
        sourceIpFrequency.put(srcIp, count);

        return count == ALERT_THRESHOLD;
    }

    public synchronized void reset() {
        capturedPackets.clear();
        protocolCounts.clear();
        sourceIpFrequency.clear();
        totalBytesTransferred = 0;
    }

    public synchronized int getTotalPackets() {
        return capturedPackets.size();
    }

    public synchronized long getTotalBytes() {
        return totalBytesTransferred;
    }

    public synchronized int getProtocolCount(String protocol) {
        return protocolCounts.getOrDefault(protocol, 0);
    }

    // Restored so NetworkMonitorApp.java (console version) also compiles cleanly
    public synchronized void printSummaryReport() {
        System.out.println("\n=======================================================");
        System.out.println("           NETWORK TRAFFIC ANALYSIS SUMMARY            ");
        System.out.println("=======================================================");
        System.out.println("Total Packets Captured : " + capturedPackets.size());
        System.out.printf("Total Data Transferred : %.2f KB (%d bytes)%n",
                totalBytesTransferred / 1024.0, totalBytesTransferred);

        System.out.println("\n--- Protocol Distribution ---");
        for (Map.Entry<String, Integer> entry : protocolCounts.entrySet()) {
            double percentage = (entry.getValue() * 100.0) / capturedPackets.size();
            System.out.printf("%-10s : %d packets (%.1f%%)%n",
                    entry.getKey(), entry.getValue(), percentage);
        }

        System.out.println("\n--- Top Active Source IPs ---");
        sourceIpFrequency.entrySet().stream()
                .sorted((a, b) -> b.getValue().compareTo(a.getValue()))
                .limit(5)
                .forEach(entry -> System.out.println(entry.getKey() + " -> " + entry.getValue() + " packets"));
        System.out.println("=======================================================");
    }

    public synchronized void exportToCSV(String fileName) throws IOException {
        try (PrintWriter writer = new PrintWriter(new FileWriter(fileName))) {
            writer.println("Timestamp,Protocol,Source_IP,Source_Port,Destination_IP,Destination_Port,Size_Bytes");
            for (PacketInfo p : capturedPackets) {
                writer.printf("%s,%s,%s,%d,%s,%d,%d%n",
                        p.getTimestamp(), p.getProtocol(), p.getSourceIp(),
                        p.getSourcePort(), p.getDestinationIp(), p.getDestinationPort(), p.getLength());
            }
        }
    }
}