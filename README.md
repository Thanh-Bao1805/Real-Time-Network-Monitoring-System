
REAL-TIME NETWORK MONITORING SYSTEM
HỆ THỐNG GIÁM SÁT MẠNG THỜI GIAN THỰC

1. GIỚI THIỆU
Real-Time Network Monitoring System là một hệ thống giám sát mạng được xây dựng bằng Java nhằm thu thập,
phân tích và hiển thị lưu lượng mạng theo thời gian thực.

Hệ thống sử dụng thư viện pcap4j để bắt gói tin trực tiếp từ card mạng thông qua Npcap, sau đó thực hiện
phân tích dữ liệu nhằm phát hiện các hành vi bất thường và các dấu hiệu tấn công mạng.

Ứng dụng cung cấp dashboard trực quan giúp người dùng theo dõi hoạt động mạng, thống kê lưu lượng và
nhận cảnh báo khi phát hiện các mối đe dọa.

Dự án được thực hiện nhằm mục đích nghiên cứu, học tập và minh họa các kỹ thuật giám sát mạng
trong môn Lập Trình Mạng.

2. MỤC TIÊU HỆ THỐNG
- Giám sát lưu lượng mạng theo thời gian thực
- Thu thập dữ liệu gói tin từ giao diện mạng
- Phân tích thống kê hoạt động mạng
- Phát hiện các hành vi bất thường trong lưu lượng mạng
- Nhận diện một số dạng tấn công phổ biến
- Hiển thị dữ liệu trực quan qua biểu đồ
- Lưu trữ dữ liệu phục vụ phân tích sau này

3. CÔNG NGHỆ SỬ DỤNG
Java 17 – Ngôn ngữ lập trình chính
pcap4j – Thư viện bắt gói tin mạng
Npcap – Driver hỗ trợ capture packet
Java Swing – Xây dựng giao diện người dùng
JFreeChart – Hiển thị biểu đồ thời gian thực
Gradle – Công cụ build project
SLF4J + Logback – Quản lý hệ thống logging
HikariCP – Connection Pool cho database
Microsoft SQL Server – Lưu trữ dữ liệu hệ thống

4. KIẾN TRÚC HỆ THỐNG

Network Interface
        |
        v
Packet Capture Layer
        |
        v
Traffic Analysis Layer
        |
        v
Threat Detection Layer
        |
        v
Data Persistence Layer
        |
        v
Visualization Dashboard

5. CÁC THÀNH PHẦN CHÍNH

Packet Capture Layer
Chịu trách nhiệm thu thập gói tin từ giao diện mạng.
Chức năng:
- Bắt gói tin từ card mạng
- Áp dụng bộ lọc BPF
- Trích xuất metadata của packet

Traffic Analysis Layer
Thực hiện phân tích lưu lượng mạng:
- Tính toán Packet Rate
- Phân tích Network Bandwidth
- Phân tích Destination IP
- Phát hiện pattern bất thường

Threat Detection Layer
Phát hiện các hành vi tấn công mạng:
- DDoS Attack
- SYN Flood
- UDP Flood
- HTTP Flood
- Port Scanning
- Abnormal Traffic Pattern

Persistence Layer
Lưu trữ dữ liệu giám sát vào cơ sở dữ liệu bằng HikariCP.

Visualization Layer
Cung cấp giao diện dashboard hiển thị:
- Lưu lượng mạng thời gian thực
- Thống kê packet
- Cảnh báo tấn công
- Trạng thái hệ thống

6. LUỒNG XỬ LÝ DỮ LIỆU

Network Interface
      |
      v
pcap4j Packet Capture
      |
      v
PacketCaptureService
      |
      +-- TrafficAnalyzer
      |
      +-- ThreatDetector
      |
      +-- Dashboard
      |
      +-- Database Logger

7. CẤU HÌNH HỆ THỐNG

Các tham số được cấu hình trong file:
config.properties

Một số tham số quan trọng:
- packetRatePerMinuteThreshold
- bytesPerMinuteThreshold
- uniqueDestinationsThreshold
- alertCooldownSeconds

8. YÊU CẦU HỆ THỐNG

- Windows 10 hoặc Windows 11
- Java 17 trở lên
- Npcap đã được cài đặt
- Gradle

9. HƯỚNG DẪN BUILD VÀ CHẠY

Build project:
gradlew.bat clean build

Chạy ứng dụng:
gradlew.bat run

10. HƯỚNG PHÁT TRIỂN

- Phát triển Web Dashboard
- Tích hợp Machine Learning để phát hiện bất thường
- Xây dựng hệ thống Network Monitoring phân tán
- Tích hợp Kafka hoặc ELK Stack để phân tích dữ liệu lớn

11. TÁC GIẢ

Nguyễn Thanh Bảo
GitHub: https://github.com/Thanh-Bao1805

12. LICENSE

Dự án được phát triển cho mục đích học tập và nghiên cứu.
