# Hệ thống giám sát mạng thời gian thực (Java + pcap4j)

## Tính năng
- Bắt gói tin thời gian thực trên card mạng (Npcap/WinPcap API)
- Phân tích lưu lượng cơ bản: tốc độ gói, băng thông, nghi vấn quét cổng (nhiều đích)
- Cảnh báo tức thì hiển thị trong UI
- Biểu đồ throughput (Bytes/s) theo thời gian
- Cấu hình ngưỡng và bộ lọc BPF qua `config.properties`

## Yêu cầu
- Windows 10/11
- JDK 17 (hoặc cao hơn, đã cài đặt JAVA_HOME)
- Npcap (chọn chế độ "WinPcap API-compatible Mode")
- Gradle (nếu chưa có, dùng Gradle Wrapper, xem bên dưới)

## Cài đặt Npcap
1. Tải Npcap từ `https://nmap.org/npcap/`
2. Khi cài đặt, bật tùy chọn "Install Npcap in WinPcap API-compatible Mode"

## Build & Run
### Cách 1: Dùng Gradle sẵn có
```bash
gradle build -x test
gradle run
```

### Cách 2: Dùng Gradle Wrapper
Nếu bạn muốn, thêm wrapper và chạy:
```bash
./gradlew.bat build -x test
./gradlew.bat run
```

## Cấu hình
- Sửa tệp `config.properties` để thay đổi ngưỡng và bộ lọc BPF
- Một số khóa:
  - `packetRatePerMinuteThreshold`: Ngưỡng số gói/phút theo nguồn
  - `bytesPerMinuteThreshold`: Ngưỡng băng thông/phút theo nguồn
  - `uniqueDestinationsThreshold`: Ngưỡng số đích/5 phút theo nguồn
  - `bpfFilter`: Bộ lọc BPF (ví dụ `tcp or udp`, `port 80`...)

## Sử dụng
1. Mở ứng dụng
2. Chọn card mạng ở thanh công cụ
3. (Tuỳ chọn) Nhập bộ lọc BPF
4. Nhấn Start để bắt gói và xem biểu đồ + cảnh báo
5. Nhấn Stop để dừng

## Lưu ý
- Cần quyền admin để bắt gói trên một số card mạng
- pcap4j yêu cầu Npcap hoạt động đúng; nếu không thấy card mạng, hãy kiểm tra cài đặt Npcap

## Cấu trúc mã nguồn
- `net.monitor.capture.PacketCaptureService`: Bắt gói
- `net.monitor.analyze.TrafficAnalyzer`: Phân tích và phát hiện bất thường
- `net.monitor.alert.AlertService`: Kênh phát cảnh báo tới UI
- `net.monitor.ui.*`: Giao diện Swing (Dashboard, Charts, Alerts)
- `net.monitor.config.*`: Tải cấu hình và ngưỡng cảnh báo

## Mở rộng đề tài
- Thêm phát hiện DDoS theo SYN rate / incomplete handshake
- Thêm lưu trữ dữ liệu (SQLite) và báo cáo
- Thêm dashboard web (Spring Boot) hoặc gRPC exporter
