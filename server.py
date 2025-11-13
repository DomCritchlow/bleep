#!/usr/bin/env python3
"""
Bleep v1.0.0 - The friendly BLE scanner
Your Bluetooth detective in the wild!

A fun, powerful tool for BLE device discovery, monitoring, and security testing.
Configuration is loaded from config/ directory and modular components are in src/bleep/.

For setup instructions, see README.md
"""

import sys
from pathlib import Path

# Add src to Python path for module imports
sys.path.insert(0, str(Path(__file__).parent / 'src'))

import asyncio
import json
from datetime import datetime
from flask import Flask, render_template
from flask_socketio import SocketIO
from bleak import BleakScanner, BleakClient
from bleak.exc import BleakError

# Import configuration system
try:
    from bleep.config_loader import get_config
    CONFIG = get_config()
    APP_VERSION = CONFIG.get('app', 'app', 'version', default='1.0.0')
    APP_NAME = CONFIG.get('app', 'app', 'name', default='Bleep')
except ImportError:
    print("Warning: Could not import config system, using defaults")
    CONFIG = None
    APP_VERSION = '1.0.0'
    APP_NAME = 'Bleep'

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ble-scanner-secret'
socketio = SocketIO(app, cors_allowed_origins="*")

# Store discovered devices
discovered_devices = {}
device_rssi_history = {}  # Track RSSI over time
scanning = False
scan_task = None

def format_timestamp():
    """Get formatted timestamp"""
    return datetime.now().strftime('%H:%M:%S.%f')[:-3]

def bytes_to_hex(data):
    """Convert bytes to hex string"""
    if data:
        return ' '.join(f'{b:02x}' for b in data)
    return ''

def bytes_to_dec(data):
    """Convert bytes to decimal string"""
    if data:
        return ' '.join(str(b) for b in data)
    return ''

def try_decode_ip_address(data):
    """Try to decode data as an IP address"""
    if len(data) == 4:
        # IPv4 address
        return '.'.join(str(b) for b in data)
    elif len(data) == 16:
        # IPv6 address
        parts = []
        for i in range(0, 16, 2):
            parts.append(f'{data[i]:02x}{data[i+1]:02x}')
        return ':'.join(parts)
    return None

def try_decode_string(data):
    """Try to decode data as a UTF-8 string"""
    try:
        decoded = data.decode('utf-8', errors='ignore').strip('\x00').strip()
        # Check if it's printable
        if decoded and decoded.isprintable():
            return decoded
    except:
        pass
    return None

def decode_value_comprehensive(data):
    """Decode bytes into all possible interpretations"""
    if not data or len(data) == 0:
        return {}
    
    results = {}
    
    # String interpretation
    string = try_decode_string(data)
    if string:
        results['string'] = string
    
    # IP address
    ip = try_decode_ip_address(data)
    if ip:
        results['ip'] = ip
    
    # Single byte
    if len(data) == 1:
        results['uint8'] = data[0]
        results['int8'] = data[0] if data[0] < 128 else data[0] - 256
        results['bool'] = bool(data[0])
        results['hex'] = f'0x{data[0]:02x}'
    
    # Two bytes
    elif len(data) == 2:
        results['uint16_le'] = int.from_bytes(data, byteorder='little', signed=False)
        results['uint16_be'] = int.from_bytes(data, byteorder='big', signed=False)
        results['int16_le'] = int.from_bytes(data, byteorder='little', signed=True)
        results['int16_be'] = int.from_bytes(data, byteorder='big', signed=True)
    
    # Four bytes
    elif len(data) == 4:
        results['uint32_le'] = int.from_bytes(data, byteorder='little', signed=False)
        results['uint32_be'] = int.from_bytes(data, byteorder='big', signed=False)
        results['int32_le'] = int.from_bytes(data, byteorder='little', signed=True)
        results['int32_be'] = int.from_bytes(data, byteorder='big', signed=True)
        
        # Try float32
        try:
            import struct
            results['float32_le'] = struct.unpack('<f', data)[0]
            results['float32_be'] = struct.unpack('>f', data)[0]
        except:
            pass
    
    # Eight bytes
    elif len(data) == 8:
        results['uint64_le'] = int.from_bytes(data, byteorder='little', signed=False)
        results['uint64_be'] = int.from_bytes(data, byteorder='big', signed=False)
        
        # Try float64
        try:
            import struct
            results['float64_le'] = struct.unpack('<d', data)[0]
            results['float64_be'] = struct.unpack('>d', data)[0]
        except:
            pass
    
    # Hex representation always
    results['hex'] = bytes_to_hex(data)
    
    return results

def decode_standard_service(service_uuid, char_uuid, data):
    """Decode standard BLE service characteristics"""
    service_uuid = service_uuid.lower()
    char_uuid = char_uuid.lower()
    
    # Battery Service (0x180F)
    if '180f' in service_uuid:
        if '2a19' in char_uuid:  # Battery Level
            if len(data) >= 1:
                return {'type': 'Battery Level', 'value': f'{data[0]}%', 'raw': data[0]}
    
    # Environmental Sensing Service (0x181A)
    elif '181a' in service_uuid:
        if '2a6e' in char_uuid:  # Temperature
            if len(data) >= 2:
                temp = int.from_bytes(data[:2], byteorder='little', signed=True) / 100.0
                return {'type': 'Temperature', 'value': f'{temp}°C', 'raw': temp}
        elif '2a6f' in char_uuid:  # Humidity
            if len(data) >= 2:
                humidity = int.from_bytes(data[:2], byteorder='little', signed=False) / 100.0
                return {'type': 'Humidity', 'value': f'{humidity}%', 'raw': humidity}
        elif '2a6d' in char_uuid:  # Pressure
            if len(data) >= 4:
                pressure = int.from_bytes(data[:4], byteorder='little', signed=False) / 10.0
                return {'type': 'Pressure', 'value': f'{pressure} Pa', 'raw': pressure}
    
    # Heart Rate Service (0x180D)
    elif '180d' in service_uuid:
        if '2a37' in char_uuid:  # Heart Rate Measurement
            if len(data) >= 2:
                flags = data[0]
                hr_format = flags & 0x01
                if hr_format == 0:  # uint8
                    hr = data[1]
                else:  # uint16
                    hr = int.from_bytes(data[1:3], byteorder='little')
                return {'type': 'Heart Rate', 'value': f'{hr} BPM', 'raw': hr}
    
    # Device Information Service (0x180A)
    elif '180a' in service_uuid:
        decoded = try_decode_string(data)
        if decoded:
            names = {
                '2a29': 'Manufacturer Name',
                '2a24': 'Model Number',
                '2a25': 'Serial Number',
                '2a27': 'Hardware Revision',
                '2a26': 'Firmware Revision',
                '2a28': 'Software Revision',
            }
            for uuid_part, name in names.items():
                if uuid_part in char_uuid:
                    return {'type': name, 'value': decoded, 'raw': decoded}
    
    # Running Speed and Cadence (0x1814)
    elif '1814' in service_uuid:
        if '2a53' in char_uuid:  # RSC Measurement
            if len(data) >= 4:
                flags = data[0]
                speed = int.from_bytes(data[1:3], byteorder='little') / 256.0  # m/s
                cadence = data[3]  # steps/min
                return {'type': 'Running Speed/Cadence', 'value': f'{speed:.2f} m/s, {cadence} spm', 'raw': {'speed': speed, 'cadence': cadence}}
    
    # Cycling Speed and Cadence (0x1816)
    elif '1816' in service_uuid:
        if '2a5b' in char_uuid:  # CSC Measurement
            if len(data) >= 7:
                return {'type': 'Cycling Speed/Cadence', 'value': 'Cycling data', 'raw': bytes_to_hex(data)}
    
    return None

def get_mac_vendor(mac_address):
    """Get vendor from MAC address OUI (first 3 bytes)"""
    # Common OUI prefixes for identification
    oui_map = {
        '00:1B:63': 'Apple',
        '00:23:12': 'Apple',
        '04:0C:CE': 'Apple', 
        '28:CF:E9': 'Apple',
        '3C:2E:F9': 'Apple',
        '44:00:00': 'Apple',
        '4C:57:CA': 'Apple',
        '78:31:C1': 'Apple',
        '7C:04:D0': 'Apple',
        '84:38:35': 'Apple',
        'AC:BC:32': 'Apple',
        'BC:52:B7': 'Apple',
        'E4:9A:DC': 'Apple',
        'E8:06:88': 'Apple',
        'EC:35:86': 'Apple',
        '00:0D:3C': 'Garmin',
        '00:0E:40': 'Garmin',
        '00:17:8D': 'Polar',
        '00:22:D0': 'Polar',
        'A0:9E:1A': 'Polar',
        '00:1C:05': 'Fitbit',
        '00:FB:25': 'Fitbit',
        'D0:39:72': 'Fitbit',
        'E0:14:9E': 'Fitbit',
        '00:1B:DC': 'Samsung',
        '34:C7:31': 'Samsung',
        '00:18:E4': 'Wahoo Fitness',
        'D0:6F:28': 'Nordic Semi (common in BLE)',
        'C4:4F:33': 'Nordic Semi (common in BLE)',
        'FF:FF:FF': 'Random/Private',
    }
    
    # Extract OUI (first 3 bytes)
    oui = ':'.join(mac_address.split(':')[:3]).upper()
    return oui_map.get(oui, None)

def get_distance_estimate(rssi):
    """Estimate distance from RSSI"""
    if rssi > -50:
        return "Very close (<1m)"
    elif rssi > -70:
        return "Close (1-3m)"
    elif rssi > -85:
        return "Medium (3-10m)"
    elif rssi > -95:
        return "Far (10-30m)"
    else:
        return "Very far (>30m)"

def detect_movement(device_id, current_rssi):
    """Detect if device is moving based on RSSI changes"""
    if device_id not in device_rssi_history:
        device_rssi_history[device_id] = []
    
    history = device_rssi_history[device_id]
    history.append(current_rssi)
    
    # Keep last 10 readings
    if len(history) > 10:
        history.pop(0)
    
    # Need at least 5 readings to detect movement
    if len(history) < 5:
        return "Unknown"
    
    # Calculate variance
    avg = sum(history) / len(history)
    variance = sum((x - avg) ** 2 for x in history) / len(history)
    
    if variance > 25:  # High variance = moving
        return "Moving"
    elif variance > 10:
        return "Maybe moving"
    else:
        return "Stationary"

def decode_samsung_data(data):
    """Decode Samsung manufacturer data"""
    if not data or len(data) < 4:
        return None
    
    message_type = data[0]
    
    samsung_types = {
        0x42: 'SmartTag/Find My Mobile',
        0x01: 'Galaxy Buds',
        0x02: 'Galaxy Watch',
        0x03: 'Galaxy Phone',
    }
    
    device_type = samsung_types.get(message_type, None)
    
    # Check for battery info (sometimes in byte 3-4)
    battery = None
    if len(data) > 3 and data[3] < 100:
        battery = data[3]
    
    return {
        'type': device_type,
        'battery': battery
    }

def decode_hp_printer_data(advertisement_data):
    """Decode HP printer information from advertisement data"""
    info = {}
    
    # Extract IP address from service_data if available
    if advertisement_data.service_data:
        # HP printers often have IP in the FDF7 service data
        for uuid, data in advertisement_data.service_data.items():
            if 'fdf7' in uuid.lower() and len(data) >= 4:
                # First 4 bytes might be IP address
                ip_bytes = data[0:4]
                ip_address = '.'.join(str(b) for b in ip_bytes)
                info['ip_address'] = ip_address
                break
    
    # Extract device name from manufacturer data or service data
    if advertisement_data.manufacturer_data:
        hp_data = advertisement_data.manufacturer_data.get(101) or advertisement_data.manufacturer_data.get(0x0065)
        if hp_data and len(hp_data) > 2:
            # HP specific data parsing could go here
            info['hp_data'] = bytes_to_hex(hp_data)
    
    return info if info else None

def get_company_from_manufacturer_data(manufacturer_data):
    """Get company name from manufacturer data"""
    if not manufacturer_data:
        return None
    
    company_names = {
        0x004C: 'Apple',
        76: 'Apple',  # Same as 0x004C in decimal
        0x0006: 'Microsoft',
        0x0075: 'Samsung',
        0x0087: 'Garmin',
        0x006D: 'Polar',
        0x0157: 'Fitbit',
        0x00E0: 'Google',
        0x0059: 'Nordic Semi',
        0x0171: 'Wahoo',
        0x0589: 'Tile',
        0x0065: 'HP',
        101: 'HP',  # Same as 0x0065 in decimal
    }
    
    # Get first company ID
    for company_id in manufacturer_data.keys():
        return company_names.get(company_id, None)
    
    return None

def detection_callback(device, advertisement_data):
    """Called when a BLE device is detected"""
    device_id = device.address
    vendor = get_mac_vendor(device_id)
    
    # If no vendor from MAC, try manufacturer data
    if not vendor:
        vendor = get_company_from_manufacturer_data(advertisement_data.manufacturer_data)
    
    device_type = guess_device_type(advertisement_data.service_uuids, advertisement_data.manufacturer_data)
    
    # Samsung-specific decoding
    samsung_info = None
    if vendor == 'Samsung' and advertisement_data.manufacturer_data:
        samsung_data = advertisement_data.manufacturer_data.get(117) or advertisement_data.manufacturer_data.get(0x0075)
        if samsung_data:
            samsung_info = decode_samsung_data(samsung_data)
            if samsung_info and samsung_info['type']:
                device_type = samsung_info['type']
    
    # HP printer-specific decoding
    hp_info = None
    if vendor == 'HP' or (device_type and 'HP Printer' in device_type):
        hp_info = decode_hp_printer_data(advertisement_data)
    
    # Movement detection
    movement = detect_movement(device_id, advertisement_data.rssi)
    
    # Distance estimate
    distance = get_distance_estimate(advertisement_data.rssi)
    
    # Check if connectable (from platform_data if available)
    connectable = True  # Default assume connectable
    if hasattr(advertisement_data, 'platform_data') and advertisement_data.platform_data:
        # Check for kCBAdvDataIsConnectable in macOS data
        if isinstance(advertisement_data.platform_data, tuple) and len(advertisement_data.platform_data) > 1:
            adv_dict = advertisement_data.platform_data[1]
            if isinstance(adv_dict, dict) and 'kCBAdvDataIsConnectable' in adv_dict:
                connectable = bool(adv_dict['kCBAdvDataIsConnectable'])
    
    # Build device info
    device_info = {
        'id': device_id,
        'name': device.name or 'Unknown',
        'rssi': advertisement_data.rssi,
        'timestamp': format_timestamp(),
        'vendor': vendor,
        'device_type': device_type,
        'distance': distance,
        'movement': movement,
        'connectable': connectable,
        'battery': samsung_info['battery'] if samsung_info and samsung_info.get('battery') else None,
        'ip_address': None,  # Will be filled in by security audit/deep scan
        'decoded_info': {}  # Additional decoded information
    }
    
    # Log device discovery or update
    if device_id not in discovered_devices:
        discovered_devices[device_id] = device_info
        socketio.emit('device_discovered', device_info)
        
        vendor_info = f" [{vendor}]" if vendor else ""
        log_message(
            f"🆕 New device discovered: {device_info['name']}{vendor_info}",
            'success',
            device_info['name'],
            device_id
        )
        
        # Log identifying information
        if vendor:
            log_message(f"Vendor: {vendor}", 'info', device_info['name'], device_id)
        
        # Log what services it advertises
        if device_type:
            log_message(f"Device Type: {device_type}", 'info', device_info['name'], device_id)
        
        # Log HP printer-specific info
        if hp_info:
            if hp_info.get('ip_address'):
                log_message(f"🖨️ Printer IP Address: {hp_info['ip_address']}", 'warning', device_info['name'], device_id)
    else:
        # Update all fields for existing devices
        discovered_devices[device_id]['rssi'] = advertisement_data.rssi
        discovered_devices[device_id]['timestamp'] = device_info['timestamp']
        discovered_devices[device_id]['distance'] = distance
        discovered_devices[device_id]['movement'] = movement
        discovered_devices[device_id]['connectable'] = connectable
        # Update vendor and device_type if they were detected
        if vendor:
            discovered_devices[device_id]['vendor'] = vendor
        if device_type:
            discovered_devices[device_id]['device_type'] = device_type
        if samsung_info and samsung_info.get('battery'):
            discovered_devices[device_id]['battery'] = samsung_info['battery']
        
        # Emit device update to refresh UI
        socketio.emit('device_discovered', discovered_devices[device_id])
    
    # Log all advertisement data (every packet)
    log_device_data(device_info['name'], device_id, advertisement_data)

def guess_device_type_from_manufacturer_data(manufacturer_data):
    """Guess Apple device type from manufacturer data"""
    if not manufacturer_data:
        return None
    
    # Check for Apple data (76 or 0x004C)
    apple_data = manufacturer_data.get(76) or manufacturer_data.get(0x004C)
    if apple_data and len(apple_data) > 0:
        message_type = apple_data[0]
        apple_types = {
            0x01: 'iBeacon',
            0x02: 'AirPods Proximity',
            0x05: 'AirDrop',
            0x07: 'AirPods',
            0x09: 'AirPlay/Handoff',
            0x0A: 'Handoff',
            0x0C: 'Find My',
            0x0F: 'Nearby Info',
            0x10: 'Nearby Action',
            0x12: 'AirTag',
        }
        return apple_types.get(message_type, 'Apple device')
    
    return None

def guess_device_type(service_uuids, manufacturer_data=None):
    """Guess device type from advertised services"""
    if service_uuids:
        services = [s.lower() for s in service_uuids]
        
        # HP Printer (Wi-Fi Direct)
        if 'fe78' in str(services) or '0000fe78' in str(services):
            return "HP Printer (Wi-Fi Direct)"
        
        if '0000180d' in str(services):
            return "Heart Rate Monitor"
        if '0000181c' in str(services):
            return "Fitness sensor"
        if '00001812' in str(services):
            return "Keyboard/Mouse"
        if '0000110b' in str(services):
            return "Audio device"
        if '0000181b' in str(services):
            return "Body composition"
        if 'fe9f' in str(services):
            return "Google Nearby"
        if 'fe2c' in str(services):
            return "Apple Continuity"
        if 'fd6f' in str(services):
            return "Apple Nearby"
        if 'fef4' in str(services):
            return "Tile tracker"
    
    # If no services, try manufacturer data
    if manufacturer_data:
        mfr_type = guess_device_type_from_manufacturer_data(manufacturer_data)
        if mfr_type:
            return mfr_type
    
    return None

def log_device_data(device_name, device_id, adv_data):
    """Log raw advertisement data"""
    
    # === RAW MODE: Show EXACTLY what we receive ===
    log_message(
        f"▼ RAW PACKET DATA ▼",
        'info',
        device_name,
        device_id
    )
    
    # RSSI (just the number)
    log_message(
        f"rssi = {adv_data.rssi}",
        'data',
        device_name,
        device_id
    )
    
    # Local Name (raw string or None)
    log_message(
        f"local_name = {repr(adv_data.local_name)}",
        'data',
        device_name,
        device_id
    )
    
    # Service UUIDs (raw list)
    log_message(
        f"service_uuids = {adv_data.service_uuids}",
        'data',
        device_name,
        device_id
    )
    
    # Service Data (raw dict of UUID -> bytes)
    if adv_data.service_data:
        log_message(
            f"service_data = {{",
            'data',
            device_name,
            device_id
        )
        for uuid, data in adv_data.service_data.items():
            hex_str = bytes_to_hex(data)
            log_message(
                f"  '{uuid}': bytes({list(data)})  # HEX: {hex_str}",
                'data',
                device_name,
                device_id
            )
        log_message(
            f"}}",
            'data',
            device_name,
            device_id
        )
    else:
        log_message(
            f"service_data = {{}}",
            'data',
            device_name,
            device_id
        )
    
    # Manufacturer Data (raw dict of int -> bytes)
    if adv_data.manufacturer_data:
        log_message(
            f"manufacturer_data = {{",
            'data',
            device_name,
            device_id
        )
        for company_id, data in adv_data.manufacturer_data.items():
            hex_str = bytes_to_hex(data)
            log_message(
                f"  {company_id}: bytes({list(data)})  # 0x{company_id:04x}, HEX: {hex_str}",
                'data',
                device_name,
                device_id
            )
        log_message(
            f"}}",
            'data',
            device_name,
            device_id
        )
    else:
        log_message(
            f"manufacturer_data = {{}}",
            'data',
            device_name,
            device_id
        )
    
    # TX Power (raw integer or None)
    log_message(
        f"tx_power = {adv_data.tx_power}",
        'data',
        device_name,
        device_id
    )
    
    # Platform Data (OS-specific extras)
    if hasattr(adv_data, 'platform_data') and adv_data.platform_data:
        log_message(
            f"platform_data = {adv_data.platform_data}",
            'data',
            device_name,
            device_id
        )
    
    log_message(
        f"▲ END PACKET ▲",
        'info',
        device_name,
        device_id
    )

def log_message(message, msg_type='info', device_name=None, device_id=None):
    """Send log message to clients"""
    socketio.emit('log', {
        'timestamp': format_timestamp(),
        'type': msg_type,
        'device': device_name,
        'device_id': device_id,
        'message': message
    })

async def scan_ble_devices():
    """Continuously scan for BLE devices"""
    global scanning
    
    log_message('Starting passive BLE scan...', 'system')
    log_message('All nearby devices will appear automatically', 'system')
    
    scanner = BleakScanner(detection_callback=detection_callback)
    
    try:
        await scanner.start()
        scanning = True
        
        # Keep scanning until stopped
        while scanning:
            await asyncio.sleep(1)
            
    except Exception as e:
        log_message(f'Scan error: {str(e)}', 'error')
    finally:
        await scanner.stop()
        scanning = False
        log_message('Scan stopped', 'warning')

async def security_audit_device(device_id, device_name):
    """
    Perform security audit on a BLE device
    Tests:
    - Connection without authentication
    - Service enumeration
    - Characteristic permissions (read/write)
    - Pairing requirements
    """
    log_message(f'🔐 Starting security audit...', 'warning', device_name, device_id)
    
    audit_results = {
        'device_id': device_id,
        'device_name': device_name,
        'timestamp': format_timestamp(),
        'connection_test': None,
        'services': [],
        'security_issues': [],
        'pairing_required': False
    }
    
    try:
        log_message(f'→ Attempting connection (no auth)...', 'info', device_name, device_id)
        
        async with BleakClient(device_id, timeout=10.0) as client:
            if client.is_connected:
                log_message(f'✓ Connected without authentication!', 'success', device_name, device_id)
                audit_results['connection_test'] = 'success_no_auth'
                audit_results['security_issues'].append('Device accepts connections without authentication')
                
                # Enumerate all services
                log_message(f'→ Enumerating GATT services...', 'info', device_name, device_id)
                services = list(client.services)
                
                log_message(f'Found {len(services)} services', 'info', device_name, device_id)
                
                # Track authentication status
                auth_stats = {
                    'readable_no_auth': 0,
                    'writable_no_auth': 0,
                    'requires_auth': 0,
                    'requires_encryption': 0,
                    'read_failed': 0
                }
                
                # Track decoded information
                decoded_data = {
                    'ip_address': None,
                    'ipv6_address': None,
                    'device_name': None,
                    'other_info': []
                }
                
                for service in services:
                    # Check if still connected
                    if not client.is_connected:
                        log_message(f'⚠ Connection lost, stopping audit', 'warning', device_name, device_id)
                        break
                    
                    service_info = {
                        'uuid': service.uuid,
                        'description': service.description,
                        'characteristics': []
                    }
                    
                    log_message(f'📋 Service: {service.uuid[:8]}... ({service.description})', 'data', device_name, device_id)
                    
                    for char in service.characteristics:
                        char_info = {
                            'uuid': char.uuid,
                            'description': char.description,
                            'properties': char.properties,
                            'readable': False,
                            'writable': False,
                            'read_value': None,
                            'requires_auth': False
                        }
                        
                        # Log characteristic properties
                        props = ', '.join(char.properties)
                        log_message(f'  └─ Char: {char.uuid[:8]}... [{props}]', 'data', device_name, device_id)
                        
                        # Test read permission (carefully)
                        if 'read' in char.properties:
                            try:
                                value = await client.read_gatt_char(char.uuid)
                                char_info['readable'] = True
                                char_info['read_value'] = bytes_to_hex(value)
                                auth_stats['readable_no_auth'] += 1
                                log_message(f'     ✓ READ allowed: {bytes_to_hex(value)[:40]}...', 'success', device_name, device_id)
                                
                                # Try to decode useful information
                                if len(value) > 0:
                                    # Try IP address
                                    ip = try_decode_ip_address(value)
                                    if ip:
                                        if len(value) == 4:
                                            decoded_data['ip_address'] = ip
                                            log_message(f'       💡 Decoded IPv4: {ip}', 'info', device_name, device_id)
                                        else:
                                            decoded_data['ipv6_address'] = ip
                                            log_message(f'       💡 Decoded IPv6: {ip}', 'info', device_name, device_id)
                                    
                                    # Try string decode
                                    string = try_decode_string(value)
                                    if string and len(string) > 3:
                                        if 'DIRECT' in string or 'direct' in string:
                                            decoded_data['device_name'] = string
                                            log_message(f'       💡 Decoded Name: {string}', 'info', device_name, device_id)
                                        elif string not in decoded_data['other_info']:
                                            decoded_data['other_info'].append(string)
                                            log_message(f'       💡 Decoded Text: {string}', 'info', device_name, device_id)
                                
                                # Check if sensitive data is exposed
                                if len(value) > 0:
                                    audit_results['security_issues'].append(f'Characteristic {char.uuid[:8]} readable without auth')
                                    
                            except BleakError as e:
                                error_msg = str(e).lower()
                                if 'authentication' in error_msg or 'insufficient' in error_msg:
                                    char_info['requires_auth'] = True
                                    if 'encryption' in error_msg:
                                        auth_stats['requires_encryption'] += 1
                                        log_message(f'     🔒 READ requires encryption', 'warning', device_name, device_id)
                                    else:
                                        auth_stats['requires_auth'] += 1
                                        log_message(f'     ⚠ READ requires authentication', 'warning', device_name, device_id)
                                else:
                                    auth_stats['read_failed'] += 1
                                    log_message(f'     ✗ READ failed: {str(e)[:50]}', 'error', device_name, device_id)
                            except Exception as e:
                                # Catch any other errors (like disconnection)
                                auth_stats['read_failed'] += 1
                                log_message(f'     ✗ READ error: {str(e)[:50]}', 'error', device_name, device_id)
                                # Check if we're still connected
                                if not client.is_connected:
                                    log_message(f'⚠ Device disconnected during audit', 'warning', device_name, device_id)
                                    break  # Exit characteristic loop
                        
                        # Test write permission (carefully - we'll just check, not actually write)
                        if 'write' in char.properties or 'write-without-response' in char.properties:
                            char_info['writable'] = True
                            auth_stats['writable_no_auth'] += 1
                            log_message(f'     ⚠ WRITE enabled (not tested to avoid damage)', 'warning', device_name, device_id)
                            audit_results['security_issues'].append(f'Characteristic {char.uuid[:8]} appears writable')
                        
                        service_info['characteristics'].append(char_info)
                    
                    audit_results['services'].append(service_info)
                
                # Check for "Just Works" pairing
                log_message(f'→ Checking pairing method...', 'info', device_name, device_id)
                
                # If we got this far without pairing, it's either unsecured or "Just Works"
                if len(audit_results['security_issues']) > 0:
                    log_message(f'⚠ Device appears to use "Just Works" or no pairing', 'warning', device_name, device_id)
                    audit_results['pairing_required'] = False
                
                # Display authentication status summary
                log_message(f'', 'info', device_name, device_id)
                log_message(f'═══ AUTHENTICATION STATUS SUMMARY ═══', 'system', device_name, device_id)
                
                if auth_stats['readable_no_auth'] > 0:
                    log_message(
                        f'✓ {auth_stats["readable_no_auth"]} characteristic(s) readable WITHOUT authentication',
                        'success',
                        device_name,
                        device_id
                    )
                
                if auth_stats['writable_no_auth'] > 0:
                    log_message(
                        f'⚠ {auth_stats["writable_no_auth"]} characteristic(s) writable WITHOUT authentication',
                        'warning',
                        device_name,
                        device_id
                    )
                
                if auth_stats['requires_auth'] > 0:
                    log_message(
                        f'🔐 {auth_stats["requires_auth"]} characteristic(s) require authentication',
                        'info',
                        device_name,
                        device_id
                    )
                
                if auth_stats['requires_encryption'] > 0:
                    log_message(
                        f'🔒 {auth_stats["requires_encryption"]} characteristic(s) require encryption',
                        'info',
                        device_name,
                        device_id
                    )
                
                if auth_stats['read_failed'] > 0:
                    log_message(
                        f'✗ {auth_stats["read_failed"]} characteristic(s) failed to read',
                        'error',
                        device_name,
                        device_id
                    )
                
                log_message(f'═════════════════════════════════════', 'system', device_name, device_id)
                log_message(f'', 'info', device_name, device_id)
                
                log_message(f'✓ Security audit complete', 'success', device_name, device_id)
                log_message(f'Found {len(audit_results["security_issues"])} potential security issues', 'warning', device_name, device_id)
                
                # Update device info with decoded data
                if device_id in discovered_devices:
                    if decoded_data['ip_address']:
                        discovered_devices[device_id]['ip_address'] = decoded_data['ip_address']
                    if decoded_data['ipv6_address'] and not discovered_devices[device_id].get('ip_address'):
                        discovered_devices[device_id]['ip_address'] = decoded_data['ipv6_address']
                    if decoded_data['device_name']:
                        discovered_devices[device_id]['decoded_info']['device_name'] = decoded_data['device_name']
                    if decoded_data['other_info']:
                        discovered_devices[device_id]['decoded_info']['other'] = decoded_data['other_info']
                    
                    # Emit updated device info
                    socketio.emit('device_discovered', discovered_devices[device_id])
                
            else:
                log_message(f'✗ Connection failed', 'error', device_name, device_id)
                audit_results['connection_test'] = 'failed'
                
    except asyncio.TimeoutError:
        log_message(f'✗ Connection timeout - device may require pairing', 'error', device_name, device_id)
        audit_results['connection_test'] = 'timeout'
        audit_results['pairing_required'] = True
        
    except BleakError as e:
        error_msg = str(e)
        log_message(f'✗ Connection error: {error_msg}', 'error', device_name, device_id)
        audit_results['connection_test'] = 'error'
        
        if 'not connectable' in error_msg.lower():
            log_message(f'ℹ Device is not connectable (beacon only)', 'info', device_name, device_id)
        elif 'pairing' in error_msg.lower() or 'authentication' in error_msg.lower():
            log_message(f'ℹ Device requires pairing/authentication', 'info', device_name, device_id)
            audit_results['pairing_required'] = True
            
    except Exception as e:
        log_message(f'✗ Unexpected error: {str(e)}', 'error', device_name, device_id)
        audit_results['connection_test'] = 'error'
    
    # Emit audit results
    socketio.emit('audit_complete', audit_results)
    
    return audit_results

async def deep_scan_device(device_id, device_name):
    """
    Deep scan a BLE device
    - Read Device Information Service
    - Subscribe to all notifications
    - Monitor for 30 seconds
    """
    log_message(f'🔬 Starting deep scan...', 'warning', device_name, device_id)
    
    scan_results = {
        'device_id': device_id,
        'device_name': device_name,
        'timestamp': format_timestamp(),
        'device_info': {},
        'notifications': [],
        'connection_test': None
    }
    
    try:
        log_message(f'→ Connecting to device...', 'info', device_name, device_id)
        
        async with BleakClient(device_id, timeout=10.0) as client:
            if not client.is_connected:
                log_message(f'✗ Connection failed', 'error', device_name, device_id)
                scan_results['connection_test'] = 'failed'
                return scan_results
                
            log_message(f'✓ Connected!', 'success', device_name, device_id)
            scan_results['connection_test'] = 'success'
            
            # Step 1: Read ALL readable characteristics
            log_message(f'→ Reading all characteristics...', 'info', device_name, device_id)
            
            services = list(client.services)
            total_read = 0
            
            for service in services:
                service_name = service.description if hasattr(service, 'description') else 'Unknown'
                
                for char in service.characteristics:
                    if 'read' in char.properties:
                        try:
                            value = await client.read_gatt_char(char.uuid)
                            if len(value) > 0:
                                # Try standard service decode first
                                standard_decode = decode_standard_service(service.uuid, char.uuid, value)
                                
                                if standard_decode:
                                    # Standard service found!
                                    scan_results['device_info'][standard_decode['type']] = standard_decode['value']
                                    log_message(
                                        f'  ✅ {standard_decode["type"]}: {standard_decode["value"]}',
                                        'success',
                                        device_name,
                                        device_id
                                    )
                                else:
                                    # Comprehensive decode
                                    decoded = decode_value_comprehensive(value)
                                    char_name = char.description if hasattr(char, 'description') else f'{char.uuid[:8]}'
                                    
                                    # Pick best representation
                                    if 'string' in decoded and len(decoded['string']) > 2:
                                        log_message(f'  📝 {char_name}: "{decoded["string"]}"', 'info', device_name, device_id)
                                        scan_results['device_info'][char_name] = decoded['string']
                                    elif 'ip' in decoded:
                                        log_message(f'  🌐 {char_name}: {decoded["ip"]}', 'info', device_name, device_id)
                                        scan_results['device_info'][char_name] = decoded['ip']
                                    elif len(value) == 1:
                                        log_message(f'  🔢 {char_name}: {decoded["uint8"]} (0x{decoded["hex"]})', 'info', device_name, device_id)
                                    elif len(value) <= 8:
                                        # Show most likely interpretation
                                        likely_value = decoded.get('uint16_le') or decoded.get('uint32_le') or decoded.get('float32_le')
                                        if likely_value is not None:
                                            log_message(f'  🔢 {char_name}: {likely_value} | hex: {decoded["hex"]}', 'info', device_name, device_id)
                                    else:
                                        log_message(f'  📦 {char_name}: {decoded["hex"][:40]}...', 'info', device_name, device_id)
                                
                                total_read += 1
                                
                        except Exception as e:
                            # Silently skip unreadable characteristics
                            pass
            
            if total_read == 0:
                log_message(f'  ⚠️ No readable characteristics found', 'warning', device_name, device_id)
            else:
                log_message(f'  ✓ Read {total_read} characteristics', 'success', device_name, device_id)
            
            # Step 2: Subscribe to all notify/indicate characteristics
            log_message(f'→ Subscribing to notifications...', 'info', device_name, device_id)
            
            services = list(client.services)
            subscribed_count = 0
            
            notification_callbacks = {}
            
            def make_notification_handler(char_uuid, char_desc, service_uuid):
                def handler(sender, data):
                    # Try standard service decode first
                    standard_decode = decode_standard_service(service_uuid, char_uuid, data)
                    
                    if standard_decode:
                        # Standard service decoded!
                        log_message(
                            f'📬 {standard_decode["type"]}: {standard_decode["value"]}',
                            'success',
                            device_name,
                            device_id
                        )
                        scan_results['notifications'].append({
                            'characteristic': char_uuid,
                            'description': char_desc,
                            'type': standard_decode['type'],
                            'value': standard_decode['value'],
                            'raw': standard_decode['raw'],
                            'timestamp': format_timestamp()
                        })
                    else:
                        # Comprehensive decode
                        decoded = decode_value_comprehensive(data)
                        hex_data = decoded.get('hex', bytes_to_hex(data))
                        
                        log_message(
                            f'📬 Notification from {char_desc} ({char_uuid[:8]}...)',
                            'data',
                            device_name,
                            device_id
                        )
                        log_message(f'   HEX: {hex_data}', 'data', device_name, device_id)
                        
                        # Build decoded info list
                        decoded_info = []
                        
                        if 'string' in decoded:
                            decoded_info.append(f'Text: {decoded["string"]}')
                        if 'ip' in decoded:
                            decoded_info.append(f'IP: {decoded["ip"]}')
                        if 'uint8' in decoded:
                            decoded_info.append(f'uint8: {decoded["uint8"]}, int8: {decoded["int8"]}')
                        if 'uint16_le' in decoded:
                            decoded_info.append(f'uint16_le: {decoded["uint16_le"]}, int16_le: {decoded["int16_le"]}')
                        if 'float32_le' in decoded:
                            decoded_info.append(f'float32_le: {decoded["float32_le"]:.3f}')
                        if 'uint32_le' in decoded:
                            decoded_info.append(f'uint32_le: {decoded["uint32_le"]}')
                        
                        if decoded_info:
                            log_message(f'   💡 {", ".join(decoded_info)}', 'info', device_name, device_id)
                        
                        scan_results['notifications'].append({
                            'characteristic': char_uuid,
                            'description': char_desc,
                            'data': hex_data,
                            'decoded': decoded_info,
                            'timestamp': format_timestamp()
                        })
                return handler
            
            for service in services:
                for char in service.characteristics:
                    if 'notify' in char.properties or 'indicate' in char.properties:
                        try:
                            handler = make_notification_handler(char.uuid, char.description, service.uuid)
                            await client.start_notify(char.uuid, handler)
                            notification_callbacks[char.uuid] = handler
                            subscribed_count += 1
                            log_message(
                                f'  ✓ Subscribed to {char.description} ({char.uuid[:8]}...)',
                                'success',
                                device_name,
                                device_id
                            )
                        except Exception as e:
                            log_message(
                                f'  ✗ Failed to subscribe to {char.uuid[:8]}...: {str(e)[:30]}',
                                'error',
                                device_name,
                                device_id
                            )
            
            if subscribed_count == 0:
                log_message(f'  ⚠️ No notification characteristics available', 'warning', device_name, device_id)
            else:
                log_message(f'✓ Subscribed to {subscribed_count} characteristics', 'success', device_name, device_id)
                log_message(f'→ Monitoring for 30 seconds...', 'info', device_name, device_id)
                
                # Monitor for 30 seconds
                for i in range(30):
                    if not client.is_connected:
                        log_message(f'⚠️ Device disconnected during monitoring', 'warning', device_name, device_id)
                        break
                    await asyncio.sleep(1)
                    if i % 10 == 9:  # Progress update every 10 seconds
                        log_message(f'  ... {30 - i - 1} seconds remaining', 'info', device_name, device_id)
                
                # Unsubscribe from all
                for char_uuid, handler in notification_callbacks.items():
                    try:
                        await client.stop_notify(char_uuid)
                    except:
                        pass
            
            log_message(f'✓ Deep scan complete!', 'success', device_name, device_id)
            log_message(f'  Device Info Fields: {len(scan_results["device_info"])}', 'info', device_name, device_id)
            log_message(f'  Notifications Received: {len(scan_results["notifications"])}', 'info', device_name, device_id)
            
    except asyncio.TimeoutError:
        log_message(f'✗ Connection timeout', 'error', device_name, device_id)
        scan_results['connection_test'] = 'timeout'
        
    except BleakError as e:
        log_message(f'✗ BLE error: {str(e)}', 'error', device_name, device_id)
        scan_results['connection_test'] = 'error'
        
    except Exception as e:
        log_message(f'✗ Unexpected error: {str(e)}', 'error', device_name, device_id)
        scan_results['connection_test'] = 'error'
    
    # Emit scan results
    socketio.emit('deep_scan_complete', scan_results)
    
    return scan_results

@app.route('/')
def index():
    """Serve the main page"""
    return render_template('index.html')

@socketio.on('connect')
def handle_connect():
    """Client connected"""
    print('Client connected')
    
    # Send current device list
    socketio.emit('device_list', list(discovered_devices.values()))
    
    # Send status
    socketio.emit('scan_status', {'scanning': scanning})

@socketio.on('start_scan')
def handle_start_scan():
    """Start BLE scanning"""
    global scan_task, scanning
    
    if not scanning:
        log_message('Scan requested by user', 'info')
        
        # Start scan in background
        loop = asyncio.new_event_loop()
        
        def run_scan():
            asyncio.set_event_loop(loop)
            loop.run_until_complete(scan_ble_devices())
        
        import threading
        scan_task = threading.Thread(target=run_scan, daemon=True)
        scan_task.start()
        
        socketio.emit('scan_status', {'scanning': True})

@socketio.on('stop_scan')
def handle_stop_scan():
    """Stop BLE scanning"""
    global scanning
    
    if scanning:
        log_message('Stop requested by user', 'info')
        scanning = False
        socketio.emit('scan_status', {'scanning': False})

@socketio.on('clear_log')
def handle_clear_log():
    """Clear the log"""
    log_message('Log cleared by user', 'system')

@socketio.on('clear_devices')
def handle_clear_devices():
    """Clear discovered devices"""
    global discovered_devices
    discovered_devices = {}
    socketio.emit('devices_cleared')
    log_message('Device list cleared', 'system')

@socketio.on('security_audit')
def handle_security_audit(data):
    """Perform security audit on a device"""
    device_id = data.get('device_id')
    device_name = data.get('device_name', 'Unknown')
    
    if not device_id:
        log_message('Security audit failed: no device ID provided', 'error')
        return
    
    log_message(f'Security audit requested for {device_name}', 'system')
    
    # Run audit in background
    def run_audit():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(security_audit_device(device_id, device_name))
    
    import threading
    audit_thread = threading.Thread(target=run_audit, daemon=True)
    audit_thread.start()

@socketio.on('deep_scan')
def handle_deep_scan(data):
    """Perform deep scan on a device"""
    device_id = data.get('device_id')
    device_name = data.get('device_name', 'Unknown')
    
    if not device_id:
        log_message('Deep scan failed: no device ID provided', 'error')
        return
    
    log_message(f'Deep scan requested for {device_name}', 'system')
    
    # Run scan in background
    def run_scan():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(deep_scan_device(device_id, device_name))
    
    import threading
    scan_thread = threading.Thread(target=run_scan, daemon=True)
    scan_thread.start()

if __name__ == '__main__':
    print("""
╔════════════════════════════════════════════════════════╗
║                                                        ║
║   🔵 Bleep v1.0.0                                     ║
║   Your friendly Bluetooth detective!                  ║
║                                                        ║
║   "BLE + beep = Bleep!" 📡                           ║
║                                                        ║
║   Open your browser and go to:                        ║
║   👉 http://localhost:5005                            ║
║                                                        ║
║   ✨ What Bleep can do:                              ║
║   • Passive BLE scanning (no pairing needed!)         ║
║   • Security audits & deep scans                      ║
║   • Auto-decode services & manufacturer data          ║
║   • Detect device types (AirTags, printers, etc.)     ║
║                                                        ║
║   📚 Docs: README.md | Made with 💙                  ║
║                                                        ║
╚════════════════════════════════════════════════════════╝
    """)
    
    socketio.run(app, host='0.0.0.0', port=5005, debug=False, allow_unsafe_werkzeug=True)

