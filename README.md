# N4.2 – Hệ thống thu thập và phân tích cảnh báo Router, Switch và Firewall

Prototype/PoC xây dựng pipeline thu thập, khử nhạy cảm, chuẩn hóa, gom nhóm, tương quan và trực quan hóa cảnh báo mạng trên nền tảng **Fluent Bit + Python (FastAPI) + OpenSearch + OpenSearch Dashboards**.

## 1. Cấu trúc thư mục
- `docker-compose.yml`: Khởi chạy OpenSearch, OpenSearch Dashboards, Python Processor và Fluent Bit.
- `collector/`: Cấu hình Fluent Bit (`fluent-bit.conf`, `parsers.conf`).
- `processor/`: Mã nguồn Python chuẩn hóa (`parser.py`), khử nhạy cảm (`sanitizer.py`), gom nhóm/tương quan (`correlator.py`), ghi OpenSearch (`storage.py`) và unit test (`tests/test_pipeline.py`).
- `simulator/`: Script giả lập log Router/Switch/Firewall qua Syslog UDP, File log và HTTP API (`simulator.py`).
- `storage/`: Index templates chuẩn cho `network-alerts-*` và `network-incidents-*`.
- `scripts/`: Script xuất báo cáo CSV/HTML (`export_report.py`) và kiểm thử tải đo KPI (`benchmark_kpi.py`).
- `docs/`: Sơ đồ kiến trúc, hạn chế và hướng phát triển (`architecture.md`).

## 2. Yêu cầu môi trường
- Docker Desktop / Docker Engine + Docker Compose
- RAM khuyến nghị: 8–16 GB
- Python 3.10+ (để chạy `simulator.py` và `scripts/`)

## 3. Hướng dẫn chạy nhanh
```powershell
# 1. Khởi chạy toàn bộ hệ thống
docker compose up -d --build

# 2. Kiểm tra trạng thái processor
curl http://localhost:8000/health

# 3. Chạy giả lập đa nguồn
python simulator/simulator.py --mode syslog --scenario mixed --count 50
python simulator/simulator.py --mode file --scenario flapping
python simulator/simulator.py --mode api --scenario bruteforce

# 4. Chạy unit test (trong container hoặc môi trường có pytest)
docker exec alert-processor pytest tests/test_pipeline.py -v

# 5. Chạy kiểm thử tải cơ bản & xuất báo cáo
python scripts/benchmark_kpi.py --mode syslog --count 500 --rate 200
python scripts/export_report.py
```

## 4. Truy cập giao diện & Import Dashboard mẫu
- **OpenSearch Dashboards:** `http://localhost:5601`
- **OpenSearch REST API:** `http://localhost:9200`
- **Processor Health API:** `http://localhost:8000/health`

Để nạp sẵn Dashboard NOC & bộ lọc khi mới clone về:
1. Mở `http://localhost:5601` → menu `☰` → **Management** → **Dashboards Management** → **Saved Objects**.
2. Bấm **Import** → chọn file `dashboards/export.ndjson` → bấm **Import**.
3. Vào lại `☰` → **Dashboard** → mở **Network Alert NOC Dashboard** (chọn khung thời gian `Last 24 hours` hoặc `Last 30 minutes`).
