# Kiến trúc hệ thống thu thập và phân tích cảnh báo mạng (N4.2)

## 1. Sơ đồ kiến trúc tổng thể

```mermaid
flowchart LR
    subgraph Sources["Nguồn dữ liệu giả lập / Lab (đã khử nhạy cảm)"]
        S1["Router (Cisco IOS)\nRFC 3164 Syslog"]
        S2["Switch (Access/Dist)\nPort-Security / STP"]
        S3["Firewall (Edge)\nRFC 5424 Key-Value"]
        S4["File Log / Loghub\n& HTTP API giả lập"]
    end

    subgraph Collector["Tầng thu thập"]
        FB["Fluent Bit\n- UDP :5514 (Syslog)\n- Tail (File log)"]
    end

    subgraph Processor["Tầng xử lý (Python FastAPI)"]
        SAN["Sanitizer\nChe credential & IP"]
        PAR["Parser & Normalizer\nChuẩn hóa Schema JSON"]
        COR["Correlator\nGom nhóm / Flapping / Brute-force"]
    end

    subgraph Storage["Lưu trữ & Hiển thị"]
        OS[("OpenSearch (:9200)\n- network-alerts-*\n- network-incidents-*")]
        OSD["OpenSearch Dashboards (:5601)\nDiscover / Visualize / Alerting"]
        RPT["Scripts Báo cáo & KPI\nCSV / HTML / Load Test"]
    end

    S1 & S2 & S3 -->|UDP 5514| FB
    S4 -->|File tail| FB
    FB -->|HTTP JSON /ingest| SAN
    S4 -->|HTTP POST /api/alerts| SAN
    SAN --> PAR --> COR -->|"Bulk API (_bulk)"| OS
    OS --> OSD
    OS --> RPT
```

## 2. Luồng xử lý dữ liệu
1. **Tiếp nhận đa nguồn:** Fluent Bit nhận Syslog qua UDP `5514` và đọc file log; song song Python Processor mở REST API `/api/alerts`.
2. **Khử nhạy cảm (Sanitization):** Tự động thay thế `password`, `token`, `snmp-server community` thành `***REDACTED***`; giữ nguyên dải IP tài liệu RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) và có chế độ ẩn danh IP ngoài lab.
3. **Chuẩn hóa (Normalization):** Quy đổi severity về 5 mức (`critical`, `high`, `medium`, `low`, `info`), bóc `device_name`, `device_type`, `category`, `event_code`, `src_ip`, `dst_ip`, `interface`, `group_key`.
4. **Gom nhóm & Tương quan (Correlation):**
   - `DEDUP_GROUP`: Gom các cảnh báo trùng `group_key` trong cửa sổ 5 phút thành 1 incident kèm `count`.
   - `LINK_FLAPPING`: Phát hiện interface down/up ≥ 3 lần trong 2 phút.
   - `PORT_SCAN_OR_BRUTEFORCE`: Phát hiện 1 `src_ip` bị firewall chặn ≥ 10 lần trong 1 phút.
   - `HIGH_SEVERITY_SPIKE`: Cảnh báo ngưỡng khi 1 thiết bị phát sinh ≥ 20 sự kiện `high`/`critical` trong 1 phút.
5. **Lưu trữ & Khai thác:** Dữ liệu ghi theo lô (`helpers.bulk`) vào OpenSearch, trực quan hóa trên OpenSearch Dashboards và xuất báo cáo CSV/HTML.

## 3. Hạn chế hiện tại & Hướng phát triển
- **Hạn chế:**
  - Nguồn dữ liệu hiện chủ yếu từ kịch bản giả lập và file mẫu (chưa kết nối trực tiếp SNMP Trap, NetFlow/sFlow hoặc thiết bị thật).
  - Trạng thái cửa sổ trượt (sliding window) của bộ tương quan đang lưu trong RAM của `processor`; nếu restart container thì cửa sổ đang đếm sẽ reset.
  - Đang tắt Security Plugin ở môi trường lab nội bộ để đơn giản hóa PoC.
- **Hướng phát triển tiếp theo:**
  - Tích hợp thêm hàng đợi **Redis / Kafka** trước tầng Processor để chịu tải lớn và không mất gói khi burst.
  - Bật **TLS + Role-based Access Control (RBAC)** trên OpenSearch khi đưa lên môi trường staging.
  - Bổ sung mô hình **phát hiện bất thường (Anomaly Detection)** cho chuỗi thời gian dựa trên dữ liệu metric (như NIST RAN).
