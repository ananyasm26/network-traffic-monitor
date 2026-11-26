package com.networkmonitor;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;

public class NetworkMonitorGUI extends JFrame {

    // Top Control Components
    private JComboBox<String> interfaceDropdown;
    private JButton startButton;
    private JButton stopButton;
    private JButton clearButton;
    private JButton exportButton;

    // Live Counter Labels
    private JLabel totalLabel;
    private JLabel httpsLabel;
    private JLabel httpLabel;
    private JLabel dnsLabel;
    private JLabel tcpUdpLabel;
    private JLabel icmpLabel;
    private JLabel bandwidthLabel;
    private JLabel statusLabel;

    // Live Packet Table
    private JTable packetTable;
    private DefaultTableModel tableModel;

    // Backend Capture & Analysis Objects
    private List<PcapNetworkInterface> networkInterfaces;
    private PcapHandle activeHandle;
    private volatile boolean isCapturing = false;
    private final TrafficAnalyzer analyzer = new TrafficAnalyzer();

    public NetworkMonitorGUI() {
        setTitle("Network Traffic Monitoring & Analysis System");
        setSize(980, 620);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLocationRelativeTo(null); // Center window on screen
        setLayout(new BorderLayout(10, 10));

        // 1. TOP PANEL: Adapter Selection & Control Buttons
        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 10));
        topPanel.setBorder(new EmptyBorder(5, 10, 0, 10));

        topPanel.add(new JLabel("Network Interface:"));
        interfaceDropdown = new JComboBox<>();
        interfaceDropdown.setPreferredSize(new Dimension(340, 28));
        topPanel.add(interfaceDropdown);

        startButton = new JButton("▶ Start Capture");
        startButton.setBackground(new Color(40, 167, 69));
        startButton.setForeground(Color.WHITE);
        startButton.setFocusPainted(false);

        stopButton = new JButton("■ Stop Capture");
        stopButton.setBackground(new Color(220, 53, 69));
        stopButton.setForeground(Color.WHITE);
        stopButton.setFocusPainted(false);
        stopButton.setEnabled(false);

        clearButton = new JButton("Clear");
        exportButton = new JButton("Export CSV");

        topPanel.add(startButton);
        topPanel.add(stopButton);
        topPanel.add(clearButton);
        topPanel.add(exportButton);

        // 2. DASHBOARD PANEL: Live Protocol Counters
        JPanel statsPanel = new JPanel(new GridLayout(1, 7, 8, 8));
        statsPanel.setBorder(new EmptyBorder(5, 15, 5, 15));

        totalLabel = createStatCard(statsPanel, "Total Packets", "0");
        httpsLabel = createStatCard(statsPanel, "HTTPS (443)", "0");
        httpLabel = createStatCard(statsPanel, "HTTP (80)", "0");
        dnsLabel = createStatCard(statsPanel, "DNS (53)", "0");
        tcpUdpLabel = createStatCard(statsPanel, "TCP / UDP", "0");
        icmpLabel = createStatCard(statsPanel, "ICMP (Ping)", "0");
        bandwidthLabel = createStatCard(statsPanel, "Data (KB)", "0.00");

        JPanel northContainer = new JPanel(new BorderLayout());
        northContainer.add(topPanel, BorderLayout.NORTH);
        northContainer.add(statsPanel, BorderLayout.CENTER);
        add(northContainer, BorderLayout.NORTH);

        // 3. CENTER PANEL: Live Packet Table
        String[] columns = {"Time", "Protocol", "Source IP", "Src Port", "Destination IP", "Dst Port", "Size (Bytes)"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false; // Make table read-only
            }
        };

        packetTable = new JTable(tableModel);
        packetTable.setRowHeight(24);
        packetTable.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 12));
        JScrollPane scrollPane = new JScrollPane(packetTable);
        scrollPane.setBorder(new EmptyBorder(0, 15, 0, 15));
        add(scrollPane, BorderLayout.CENTER);

        // 4. BOTTOM PANEL: Status & Security Alert Bar
        statusLabel = new JLabel("Status: Ready. Select your Wi-Fi or Ethernet adapter and click Start Capture.");
        statusLabel.setBorder(new EmptyBorder(5, 15, 10, 15));
        statusLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        add(statusLabel, BorderLayout.SOUTH);

        // Load Network Cards into Dropdown
        loadNetworkInterfaces();

        // Button Actions
        startButton.addActionListener(e -> startCapture());
        stopButton.addActionListener(e -> stopCapture());
        clearButton.addActionListener(e -> clearDashboard());
        exportButton.addActionListener(e -> exportReport());
    }

    // Helper to build clean counter boxes
    private JLabel createStatCard(JPanel parent, String title, String initialValue) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBorder(BorderFactory.createLineBorder(new Color(200, 200, 200), 1, true));
        card.setBackground(new Color(248, 249, 250));

        JLabel titleLbl = new JLabel(title, SwingConstants.CENTER);
        titleLbl.setFont(new Font("SansSerif", Font.PLAIN, 11));
        titleLbl.setBorder(new EmptyBorder(4, 2, 0, 2));

        JLabel valueLbl = new JLabel(initialValue, SwingConstants.CENTER);
        valueLbl.setFont(new Font("SansSerif", Font.BOLD, 16));
        valueLbl.setForeground(new Color(33, 37, 41));
        valueLbl.setBorder(new EmptyBorder(2, 2, 6, 2));

        card.add(titleLbl, BorderLayout.NORTH);
        card.add(valueLbl, BorderLayout.CENTER);
        parent.add(card);
        return valueLbl;
    }

    private void loadNetworkInterfaces() {
        try {
            networkInterfaces = Pcaps.findAllDevs();
            if (networkInterfaces == null || networkInterfaces.isEmpty()) {
                JOptionPane.showMessageDialog(this, "No interfaces found! Run VS Code as Administrator.",
                        "Driver Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
            for (int i = 0; i < networkInterfaces.size(); i++) {
                PcapNetworkInterface dev = networkInterfaces.get(i);
                String desc = dev.getDescription() != null ? dev.getDescription() : dev.getName();
                interfaceDropdown.addItem("[" + i + "] " + desc);
            }
        } catch (PcapNativeException ex) {
            JOptionPane.showMessageDialog(this, "Error loading Npcap: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void startCapture() {
        int selectedIndex = interfaceDropdown.getSelectedIndex();
        if (selectedIndex < 0) return;

        PcapNetworkInterface selectedDevice = networkInterfaces.get(selectedIndex);
        isCapturing = true;
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        interfaceDropdown.setEnabled(false);
        statusLabel.setForeground(new Color(0, 102, 204));
        statusLabel.setText("Status: Live capturing on " + selectedDevice.getDescription() + "...");

        // Run packet capture on a background thread so the GUI stays responsive
        new Thread(() -> {
            try {
                activeHandle = selectedDevice.openLive(65536,
                        PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 50);

                while (isCapturing) {
                    Packet packet = activeHandle.getNextPacket();
                    if (packet != null) {
                        processPacket(packet);
                    }
                }
            } catch (Exception ex) {
                if (isCapturing) {
                    SwingUtilities.invokeLater(() -> statusLabel.setText("Capture Error: " + ex.getMessage()));
                }
            } finally {
                if (activeHandle != null && activeHandle.isOpen()) {
                    activeHandle.close();
                }
            }
        }).start();
    }

    private void processPacket(Packet packet) {
        IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
        if (ipV4Packet == null) return;

        String srcIp = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipV4Packet.getHeader().getDstAddr().getHostAddress();
        String protocol = "OTHER";
        int srcPort = 0;
        int dstPort = 0;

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
            protocol = "ICMP";
        }

        PacketInfo info = new PacketInfo(srcIp, dstIp, protocol, srcPort, dstPort, packet.length());
        boolean alertTriggered = analyzer.analyzePacket(info);

        // Safely update Swing table and counters on the Event Dispatch Thread (EDT)
        SwingUtilities.invokeLater(() -> {
            tableModel.addRow(new Object[]{
                    info.getTimestamp(),
                    info.getProtocol(),
                    info.getSourceIp(),
                    info.getSourcePort(),
                    info.getDestinationIp(),
                    info.getDestinationPort(),
                    info.getLength()
            });

            // Auto-scroll table to latest packet
            int lastRow = tableModel.getRowCount() - 1;
            packetTable.scrollRectToVisible(packetTable.getCellRect(lastRow, 0, true));

            // Update Dashboard Cards
            totalLabel.setText(String.valueOf(analyzer.getTotalPackets()));
            httpsLabel.setText(String.valueOf(analyzer.getProtocolCount("HTTPS")));
            httpLabel.setText(String.valueOf(analyzer.getProtocolCount("HTTP")));
            dnsLabel.setText(String.valueOf(analyzer.getProtocolCount("DNS")));
            int tcpUdp = analyzer.getProtocolCount("TCP") + analyzer.getProtocolCount("UDP");
            tcpUdpLabel.setText(String.valueOf(tcpUdp));
            icmpLabel.setText(String.valueOf(analyzer.getProtocolCount("ICMP")));
            bandwidthLabel.setText(String.format("%.2f", analyzer.getTotalBytes() / 1024.0));

            if (alertTriggered) {
                statusLabel.setForeground(Color.RED);
                statusLabel.setText("[SECURITY ALERT] High packet rate detected from IP: " + srcIp + " (Possible scan/flood!)");
            }
        });
    }

    private void stopCapture() {
        isCapturing = false;
        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        interfaceDropdown.setEnabled(true);
        statusLabel.setForeground(new Color(40, 167, 69));
        statusLabel.setText("Status: Capture stopped. Total packets analyzed: " + analyzer.getTotalPackets());
    }

    private void clearDashboard() {
        if (isCapturing) {
            JOptionPane.showMessageDialog(this, "Stop capture before clearing the table.");
            return;
        }
        analyzer.reset();
        tableModel.setRowCount(0);
        totalLabel.setText("0");
        httpsLabel.setText("0");
        httpLabel.setText("0");
        dnsLabel.setText("0");
        tcpUdpLabel.setText("0");
        icmpLabel.setText("0");
        bandwidthLabel.setText("0.00");
        statusLabel.setForeground(Color.DARK_GRAY);
        statusLabel.setText("Status: Dashboard cleared.");
    }

    private void exportReport() {
        try {
            analyzer.exportToCSV("traffic_report.csv");
            JOptionPane.showMessageDialog(this, "Saved successfully to traffic_report.csv!",
                    "Export Complete", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Export failed: " + ex.getMessage(),
                    "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private String identifyAppProtocol(int srcPort, int dstPort, String transport) {
        if (srcPort == 80 || dstPort == 80) return "HTTP";
        if (srcPort == 443 || dstPort == 443) return "HTTPS";
        if (srcPort == 53 || dstPort == 53) return "DNS";
        return transport;
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            new NetworkMonitorGUI().setVisible(true);
        });
    }
}