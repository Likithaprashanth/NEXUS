# NEXUS | USB Forensic Examination System

**NEXUS** is a non-destructive USB forensic examination and evidence logging system built with Python (Tkinter + ReportLab), Windows PowerShell PnP enumeration, and an ESP32-S3 hardware descriptor interface.

## Key Features
- **Live USB Monitoring:** Automatically detects USB device connections and removals in real time using Windows PowerShell PnP queries (`USB\*` and `USBSTOR\*`).
- **ESP32-S3 Hardware Integration:** Connects over Serial (`COM6` @ `115200` baud) to receive JSON USB descriptor data (VID, PID, manufacturer, product, serial, speed, configuration, interface, and endpoints) without reading or altering target storage contents.
- **Forensic Integrity (SHA-256):** Automatically generates SHA-256 hashes for both text and PDF reports and includes built-in integrity verification.
- **Court-Style PDF Reports:** Generates structured examination reports (`nexus_report.py`) with custom vector branding, device identifier tables, chain-of-custody logs, and examiner declarations.
- **Persistent Connection History:** Logs every `Present`, `Connected`, and `Removed` USB event with timestamps to a local CSV audit trail (`usb_history.csv`).

## Project Files
- `main.py` — Main Tkinter GUI application, live USB scanner, ESP32-S3 serial listener, and SHA-256 verification engine.
- `nexus_report.py` — ReportLab court-style PDF report builder.
- `usb_test.py` — Standalone command-line utility for testing Windows PowerShell USB PnP detection.

## Hardware Setup (ESP32-S3)
- **Microcontroller:** ESP32-S3-N16R8 (USB Host / OTG on GPIO 19 & 20, UART serial link on `COM6`)
- **Indicators & Controls:**
  - **GPIO 4:** Green Status LED (with 220Ω resistor)
  - **GPIO 5:** Red Status LED (with 220Ω resistor)
  - **GPIO 6:** 4-Pin Tactile Push Button (connected to GND)

## Installation & Usage

1. **Install Python Dependencies:**
   ```bash
   pip install reportlab pyserial
   ```

2. **Connect the ESP32-S3 (Optional for Hardware Descriptors):**
   Flash your ESP32-S3 USB Host firmware and connect it to `COM6` (or update `ESP_PORT` in `main.py` to match your COM port).

3. **Run NEXUS:**
   ```bash
   python main.py
   ```

## Acquisition Scope & Limitations
NEXUS performs non-destructive metadata and USB descriptor identification only. It does not perform block-level imaging or read/modify files on connected target storage devices.
