# Advanced Operating System - Real Antivirus

A comprehensive antivirus system for Windows OS built with Python, featuring real-time protection, signature-based detection, quarantine management, and a user-friendly GUI.

## 🛡️ Features

### Core Functionality
- **Signature-Based Detection**: MD5/SHA256 hash-based malware detection using a comprehensive signature database
- **Real-Time Protection**: Continuous file system monitoring with automatic threat detection and quarantine
- **On-Demand Scanning**: Quick scan, full system scan, and custom directory scanning
- **Quarantine System**: Secure isolation of detected threats with restore/delete capabilities
- **Malware Database**: SQLite-based signature database with import/export functionality
- **Comprehensive Logging**: Detailed logging of all antivirus operations

### User Interface
- **Modern GUI**: Built with tkinter for intuitive user interaction
- **Real-Time Statistics**: Live display of scan results and system status
- **Threat Management**: Easy access to quarantine and signature management
- **Scan History**: Track all scanning operations and detected threats

## 📋 Requirements

- Python 3.7 or higher
- Windows OS
- Required Python packages (see requirements.txt):
  - `watchdog` - File system monitoring
  - `psutil` - System information

## 🚀 Installation

1. **Clone or download this repository**
   ```bash
   cd bhavani
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the antivirus**
   ```bash
   python main.py
   ```

## 💻 Usage

### Starting the Application
Run the main application:
```bash
python main.py
```

### Scanning Options

1. **Quick Scan**: Scans common directories (Downloads, Desktop, Temp)
2. **Full Scan**: Comprehensive scan of user directories
3. **Custom Scan**: Select any directory to scan

### Real-Time Protection
- Click "Start Protection" to enable real-time monitoring
- The system will automatically scan new and modified files
- Detected threats are automatically quarantined

### Quarantine Management
- View quarantined files: Click "View Quarantine"
- Restore files: Select a file and click "Restore"
- Delete files: Select a file and click "Delete" (permanent removal)

### Signature Management
- Add Signatures: Add new malware definitions manually
- View Signatures: Browse the malware signature database
- Import/Export: Use signature_manager.py for batch operations

## 📁 Project Structure

```
bhavani/
├── main.py                 # Main application entry point
├── antivirus_engine.py     # Core scanning engine
├── realtime_monitor.py     # Real-time file system monitor
├── quarantine_manager.py   # Quarantine system
├── signature_manager.py    # Advanced signature management
├── logger.py              # Logging system
├── antivirus_gui.py       # GUI application
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── antivirus_db.db       # SQLite database (created on first run)
├── quarantine/           # Quarantine directory (created on first run)
└── logs/                 # Log files directory (created on first run)
```

## 🔧 Components Overview

### AntivirusEngine
The core scanning engine that:
- Calculates file hashes (MD5/SHA256)
- Matches hashes against malware signatures
- Provides scan statistics and history
- Manages signature database

### RealTimeMonitor
Real-time protection system that:
- Monitors file system events (create, modify, move)
- Automatically scans suspicious files
- Triggers automatic quarantine on threat detection

### QuarantineManager
Secure isolation system that:
- Moves threats to isolated quarantine directory
- Maintains metadata about quarantined files
- Provides restore and delete functionality
- Tracks quarantine statistics

### SignatureManager
Advanced signature operations:
- List, add, update, delete signatures
- Import/export signature databases
- Query and statistics

## 🔒 Security Features

1. **Hash-Based Detection**: Uses cryptographic hashing for reliable malware identification
2. **Quarantine Isolation**: Detected threats are moved to a secure quarantine directory
3. **Real-Time Monitoring**: Continuous protection against new threats
4. **Database Tracking**: All operations logged in SQLite database

## 📊 Database Schema

### malware_signatures
Stores malware detection signatures:
- `id`: Primary key
- `name`: Threat name
- `md5_hash`: MD5 hash of malware
- `sha256_hash`: SHA256 hash (optional)
- `severity`: Threat severity (Low/Medium/High/Critical)
- `description`: Threat description

### scan_history
Records all scanning operations:
- `id`: Primary key
- `file_path`: Scanned file path
- `threat_name`: Detected threat (if any)
- `threat_hash`: Threat hash
- `action_taken`: Action performed
- `scanned_at`: Timestamp

### quarantine
Tracks quarantined files:
- `id`: Primary key
- `original_path`: Original file location
- `quarantine_path`: Quarantine location
- `threat_name`: Threat detected
- `quarantined_at`: Quarantine timestamp

## 🧪 Testing

To test the antivirus system:

1. **Create a test file** (optional - for demonstration):
   ```python
   # This would create a file with a known hash
   # In production, test with legitimate test malware files only
   ```

2. **Add a test signature**:
   - Use "Add Signature" in the GUI
   - Add MD5 hash of a test file

3. **Run a scan**:
   - Perform Quick Scan or Custom Scan
   - Verify detection and quarantine

## ⚠️ Important Notes

- **Educational Purpose**: This antivirus is designed for educational and demonstration purposes
- **Limited Signatures**: The default database contains minimal signatures. Add real malware signatures for production use
- **Performance**: Full system scans may take time depending on system size
- **Administrator Rights**: Some system directories may require administrator privileges
- **Real Malware**: Never test with real malware in production environments

## 🔄 Updates & Maintenance

### Adding New Signatures
1. Use the GUI "Add Signature" feature, or
2. Use SignatureManager programmatically:
   ```python
   from antivirus_engine import AntivirusEngine
   engine = AntivirusEngine()
   engine.add_signature("Threat.Name", "md5_hash", severity="High", description="...")
   ```

### Updating Signatures
Use SignatureManager to import updated signature databases:
```python
from signature_manager import SignatureManager
from antivirus_engine import AntivirusEngine

engine = AntivirusEngine()
manager = SignatureManager(engine)
manager.import_signatures("updated_signatures.json")
```

## 📝 Logging

All operations are logged to:
- Console output (INFO level and above)
- Log files in `logs/` directory (daily rotation)
- SQLite database for persistent history

## 🤝 Contributing

This is an educational project. Contributions for improvements are welcome:
- Enhanced detection algorithms
- Additional scanning methods
- Performance optimizations
- UI/UX improvements

## 📄 License

Educational Project - Advanced Operating System Assignment

## 👨‍💻 Author

Advanced Operating System Project - Real Antivirus Implementation

---

**For Academic/Educational Use Only**




