package com.networkmonitor;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

public class PacketInfo {
    private String timestamp;
    private String sourceIp;
    private String destinationIp;
    private String protocol;
    private int sourcePort;
    private int destinationPort;
    private int length; // Size in bytes

    public PacketInfo(String sourceIp, String destinationIp, String protocol,
            int sourcePort, int destinationPort, int length) {
        this.timestamp = LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        this.sourceIp = sourceIp;
        this.destinationIp = destinationIp;
        this.protocol = protocol;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.length = length;
    }

    // Getters for analysis and CSV export
    public String getTimestamp() {
        return timestamp;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getDestinationIp() {
        return destinationIp;
    }

    public String getProtocol() {
        return protocol;
    }

    public int getSourcePort() {
        return sourcePort;
    }

    public int getDestinationPort() {
        return destinationPort;
    }

    public int getLength() {
        return length;
    }

    @Override
    public String toString() {
        return String.format("[%s] %-6s | %s:%d  --->  %s:%d | Size: %d bytes",
                timestamp, protocol, sourceIp, sourcePort, destinationIp, destinationPort, length);
    }
}