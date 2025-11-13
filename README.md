# 🔵 Bleep

**The friendly BLE scanner that makes Bluetooth security fun**

Bleep is your go-to tool for discovering, monitoring, and security testing Bluetooth Low Energy devices. Passive scanning, deep device analysis, and security audits — all with a clean interface that doesn't take itself too seriously.

![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

> *"BLE" + "beep" = Bleep! Your Bluetooth detective in the wild.*

---

## ✨ Features

### 📡 **Passive BLE Scanning**
- **Zero-interaction discovery** - No pairing or connection required
- Real-time device discovery with live RSSI tracking
- Movement detection based on signal strength variations
- Distance estimation with proximity categories
- Vendor identification via MAC OUI lookup

### 🔍 **Deep Device Analysis**
- **Comprehensive characteristic reading** - Reads all accessible characteristics
- **Standard service decoding** - Auto-decodes Battery, Heart Rate, Environmental Sensors, Device Info, etc.
- **Multi-format parsing** - Supports uint8/16/32/64, int8/16/32/64, float32/64, strings, IP addresses
- **Manufacturer-specific decoders** - Apple, Samsung, HP printer data extraction
- **Raw packet logging** - Full hex/decimal data streams

### 🔐 **Security Auditing**
- **Connection testing** - Attempts connections without authentication
- **Permission enumeration** - Tests read/write/notify capabilities
- **Authentication detection** - Identifies "Just Works" pairing and auth requirements
- **Vulnerability reporting** - Highlights characteristics accessible without auth
- **Safe testing** - Read-only by default, avoids destructive operations

### 📊 **Smart Device Recognition**
- **Automatic device typing** - Detects AirTags, fitness trackers, printers, IoT sensors
- **Beacon detection** - Identifies non-connectable beacon-only devices
- **Battery monitoring** - Extracts battery levels when available
- **Network info extraction** - Pulls IP addresses from HP printers and other networked devices

### 🎯 **Advanced Filtering**
- **3-state filters** - Normal / Only Show / Exclude by device type
- **Device-specific logs** - Click any device to see only its packets
- **Real-time updates** - Live streaming with auto-scroll
- **Stable device list** - Devices stay in discovery order

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.8 or higher**
- **macOS** (CoreBluetooth), **Linux** (BlueZ), or **Windows** (WinRT)
- Bluetooth adapter with BLE support

### Installation

```bash
# Clone the repository
git clone https://github.com/domcritchlow/bleep.git
cd bleep

# Install dependencies
pip install -r requirements.txt

# Run Bleep
python server.py
```

### Access the Interface

Open your browser and navigate to:
```
http://localhost:5005
```

---

## 📖 Usage Guide

### Basic Scanning

1. **Start Scanning** - Click the "Start" button
2. **View Devices** - Devices appear in the left panel as discovered
3. **Click a Device** - Filter logs to show only that device's packets
4. **Stop Scanning** - Click "Stop" when done

### Security Audit

1. Discover a device (must be connectable, not beacon-only)
2. Click **🔐 Audit** button on the device card
3. Review the security findings:
   - ✅ Characteristics readable without authentication
   - ⚠️ Characteristics writable without authentication  
   - 🔐 Characteristics requiring authentication
   - Pairing method detection

### Deep Scan

1. Click **🔬 Deep Scan** on any connectable device
2. The scanner will:
   - Read ALL readable characteristics
   - Subscribe to all notifications for 30 seconds
   - Decode standard services automatically
   - Display comprehensive device information

### Filtering

Use the top bar filters to show/hide device types:
- **First click**: Normal (show all)
- **Second click**: Only (show ONLY this type)
- **Third click**: Exclude (hide this type)

---

## 🗂️ Project Structure

```
bleep/
├── src/
│   └── bleep/
│       ├── __init__.py           # Package initialization
│       ├── config_loader.py      # Configuration management
│       ├── decoders.py           # Data decoding utilities
│       └── device_detector.py    # Device type detection
├── config/
│   ├── app_config.json           # Application settings
│   ├── oui_vendors.json          # MAC vendor mappings
│   ├── company_ids.json          # Bluetooth company IDs
│   ├── standard_services.json    # GATT service definitions
│   └── device_detection.json     # Device detection rules
├── templates/
│   └── index.html                # Web UI
├── docs/
│   └── API.md                    # API documentation (coming soon)
├── tests/
│   └── test_decoders.py          # Unit tests (coming soon)
├── server.py                     # Main application entry point
├── requirements.txt              # Python dependencies
├── README.md                     # This file
├── LICENSE                       # MIT License
└── .gitignore                    # Git ignore rules
```

---

## ⚙️ Configuration

All configuration files are in JSON format and located in the `config/` directory.

### Application Settings

Edit `config/app_config.json` to customize:

```json
{
  "server": {
    "host": "0.0.0.0",
    "port": 5005,
    "debug": false
  },
  "scanner": {
    "rssi_history_size": 10,
    "movement_threshold": 5,
    "max_log_entries": 1000
  },
  "security": {
    "connection_timeout_seconds": 10,
    "deep_scan_duration_seconds": 30
  }
}
```

### Adding New Vendors

Edit `config/oui_vendors.json`:

```json
{
  "mappings": {
    "AA:BB:CC": "Your Company Name"
  }
}
```

### Adding Device Detection Rules

Edit `config/device_detection.json` to add new device type patterns.

---

## 🔒 Security & Ethics

### Ethical Use Only

This tool is designed for:
- ✅ Testing your own devices
- ✅ Security research in controlled environments
- ✅ Educational purposes
- ✅ Authorized penetration testing

**DO NOT** use this tool for:
- ❌ Unauthorized access to devices
- ❌ Violating privacy or laws
- ❌ Malicious activities

### Safety Features

- **Read-only by default** - Write operations are disabled
- **No pairing popup avoidance** - Respects OS security prompts
- **Clear warnings** - Indicates which operations may trigger pairing
- **Non-destructive** - Designed to observe, not modify

---

## 🛠️ Development

### Running Tests

```bash
# Install development dependencies
pip install pytest pytest-asyncio

# Run tests
pytest tests/
```

### Code Style

This project follows PEP 8 guidelines. Format code with:

```bash
pip install black flake8
black src/
flake8 src/
```

### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

---

## 📚 Documentation

- **[API Documentation](docs/API.md)** - API reference (coming soon)
- **[Configuration Guide](docs/CONFIG.md)** - Detailed configuration options (coming soon)
- **[Decoder Reference](docs/DECODERS.md)** - Available decoders (coming soon)

---

## 🐛 Known Issues

- **macOS pairing popups**: Some devices (e.g., Garmin watches) may trigger OS pairing prompts during security audits
- **Connection timeouts**: Devices may disconnect during deep scans if they have strict security policies

---

## 📝 Changelog

### Version 1.0.0 (2025-11-13)
- Initial release of Bleep! 🎉
- Passive BLE scanning
- Security audit functionality
- Deep scan feature
- Configuration-based decoders
- Comprehensive device detection
- Fun, friendly interface

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- Built with [Bleak](https://github.com/hbldh/bleak) - Python BLE library (the name inspiration!)
- UI powered by [Flask](https://flask.palletsprojects.com/) and [Socket.IO](https://socket.io/)
- Bluetooth SIG for GATT specifications


## 🌟 Star Bleep if you find it useful!

Made with 💙 for Bluetooth tinkerers and security researchers

