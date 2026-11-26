# 🌐 Network Traffic Monitoring and Analysis System

A real-time desktop **Network Traffic Monitoring and Analysis System** built in **Java** using **Pcap4J**, **Npcap**, and **Java Swing**. This application puts a selected Network Interface Card (NIC) into **Promiscuous Mode** to capture live network packets, decode multi-layer protocol headers, visualize live traffic metrics, detect potential single-source packet floods, and export structured logs to CSV for offline auditing.

---

## ✨ Key Features

* **Multi-Interface Discovery:** Automatically enumerates all active Wi-Fi, Ethernet, and loopback adapters on the host machine.
* **Promiscuous Mode Packet Capture:** Captures complete raw network frames (`snaplen = 65536` bytes) via a non-blocking background worker thread.
* **Multi-Layer Header Decoding:**
  * **Network Layer (Layer 3):** Extracts Source IPv4, Destination IPv4, and ICMP (`ping`) diagnostic packets.
  * **Transport Layer (Layer 4):** Parses TCP and UDP headers along with source and destination port numbers.
  * **Application Layer (Layer 7):** Identifies `HTTP` (Port 80), `HTTPS` (Port 443), and `DNS` (Port 53) traffic.
* **Interactive Java Swing Dashboard:**
  * **Start / Stop / Clear** capture controls with thread-safe UI updates on the Event Dispatch Thread (EDT).
  * **7 Real-Time Metric Cards:** Displays Total Packets, HTTPS, HTTP, DNS, TCP/UDP, ICMP, and Total Bandwidth (`KB`).
  * **Live Auto-Scrolling Packet Table:** Displays timestamp, protocol, source IP/port, destination IP/port, and frame size in bytes.
* **Threshold-Based Anomaly Detection:** Tracks per-source-IP packet frequency in $O(1)$ time and triggers a visual security alert banner when a single host exceeds 50 packets in a burst.
* **One-Click CSV Export:** Saves all captured session records into `traffic_report.csv` for spreadsheet analysis.

---

## 🛠️ Tech Stack & Prerequisites

| Component | Requirement / Version |
| :--- | :--- |
| **Language** | Java Development Kit (JDK 17 or higher) |
| **GUI Framework** | Java Swing / AWT |
| **Build Tool** | Apache Maven 3.6+ |
| **Packet Capture Library** | `org.pcap4j:pcap4j-core` & `pcap4j-packetfactory-static` (`v1.8.2`) |
| **Native Driver** | **Npcap** (Windows, installed in *WinPcap API-compatible Mode*) or **libpcap** (Linux/macOS) |

---

## 📁 Project Structure

```text
network-traffic-monitor/
 ├── pom.xml                                      # Maven configuration & Pcap4J dependencies
 ├── README.md                                    # Project documentation
 └── src/main/java/com/networkmonitor/
      ├── PacketInfo.java                         # Data model encapsulating single packet metadata
      ├── TrafficAnalyzer.java                    # Thread-safe statistical & flood detection engine
      ├── NetworkMonitorGUI.java                  # Java Swing GUI & live background capture controller
      └── NetworkMonitorApp.java                  # Console-based CLI version of the packet monitor
```

---

## 🚀 How to Setup & Run

### 1. Install Native Packet Driver
* **Windows:** Download and install [Npcap](https://npcap.com/). During setup, make sure to check **"Install Npcap in WinPcap API-compatible Mode"**.
* **Linux (Ubuntu/Debian):** Install `libpcap-dev` via `sudo apt install libpcap-dev`.

### 2. Clone the Repository
```bash
git clone https://github.com/<your-username>/network-traffic-monitor.git
cd network-traffic-monitor
```

### 3. Build & Run
> **Note:** Capturing raw packets in Promiscuous Mode requires **Administrator** (Windows) or **root/sudo** (Linux/macOS) privileges.

1. Open your IDE (**VS Code** or **IntelliJ IDEA**) **as Administrator**.
2. Reload Maven dependencies from `pom.xml`.
3. Run `com.networkmonitor.NetworkMonitorGUI`.
4. Select your active **Wi-Fi** or **Ethernet** adapter from the dropdown and click **▶ Start Capture**.

---

## 📊 Sample Output & Export

* **Live GUI Dashboard:** Displays real-time packet flows across `HTTPS`, `DNS`, `TCP/UDP`, and `ICMP` alongside cumulative data transferred in KB.
* **CSV Report (`traffic_report.csv`):**
  ```csv
  Timestamp, Protocol,Source_IP,Source_Port,Destination_IP,Destination_Port,Size_Bytes
  15:32:27,HTTPS,10.133.1.201,61479,20.184.175.12,443,54
  15:32:32,DNS,10.133.1.201,54120,8.8.8.8,53,64
  ```

---

## 🎓 Academic Context

Developed as a Computer Networks Mini Project under the Department of Computer Science and Engineering, **Sir M. Visvesvaraya Institute of Technology (SIRMVIT)**, affiliated with **Visvesvaraya Technological University (VTU)**, Belagavi.