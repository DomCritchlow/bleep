"""
BLE data decoders for various data formats and standard services.
"""
import struct
from typing import Dict, Any, Optional, List
from .config_loader import get_config


def bytes_to_hex(data: bytes) -> str:
    """
    Convert bytes to hex string representation.
    
    Args:
        data: Bytes to convert
        
    Returns:
        Hex string with space-separated bytes
    """
    if data:
        return ' '.join(f'{b:02x}' for b in data)
    return ''


def bytes_to_dec(data: bytes) -> str:
    """
    Convert bytes to decimal string representation.
    
    Args:
        data: Bytes to convert
        
    Returns:
        Decimal string with space-separated values
    """
    if data:
        return ' '.join(str(b) for b in data)
    return ''


def try_decode_ip_address(data: bytes) -> Optional[str]:
    """
    Try to decode data as an IP address (IPv4 or IPv6).
    
    Args:
        data: Bytes to decode
        
    Returns:
        IP address string or None if not a valid IP
    """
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


def try_decode_string(data: bytes) -> Optional[str]:
    """
    Try to decode data as a UTF-8 string.
    
    Args:
        data: Bytes to decode
        
    Returns:
        Decoded string or None if not valid UTF-8
    """
    try:
        decoded = data.decode('utf-8', errors='ignore').strip('\x00').strip()
        # Check if it's printable
        if decoded and decoded.isprintable():
            return decoded
    except Exception:
        pass
    return None


def decode_value_comprehensive(data: bytes) -> Dict[str, Any]:
    """
    Decode bytes into all possible interpretations.
    
    Args:
        data: Bytes to decode
        
    Returns:
        Dictionary of all possible decoded values
    """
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
            results['float32_le'] = struct.unpack('<f', data)[0]
            results['float32_be'] = struct.unpack('>f', data)[0]
        except Exception:
            pass
    
    # Eight bytes
    elif len(data) == 8:
        results['uint64_le'] = int.from_bytes(data, byteorder='little', signed=False)
        results['uint64_be'] = int.from_bytes(data, byteorder='big', signed=False)
        
        # Try float64
        try:
            results['float64_le'] = struct.unpack('<d', data)[0]
            results['float64_be'] = struct.unpack('>d', data)[0]
        except Exception:
            pass
    
    # Hex representation always
    results['hex'] = bytes_to_hex(data)
    
    return results


def decode_standard_service(service_uuid: str, char_uuid: str, data: bytes) -> Optional[Dict[str, Any]]:
    """
    Decode standard BLE service characteristics using config.
    
    Args:
        service_uuid: Service UUID
        char_uuid: Characteristic UUID
        data: Raw characteristic data
        
    Returns:
        Decoded data dictionary or None if not a standard service
    """
    config = get_config()
    services = config.get_standard_services()
    
    service_uuid = service_uuid.lower().replace('-', '')
    char_uuid = char_uuid.lower().replace('-', '')
    
    # Find matching service
    for service_id, service_config in services.items():
        if service_id in service_uuid:
            characteristics = service_config.get('characteristics', {})
            
            # Find matching characteristic
            for char_id, char_config in characteristics.items():
                if char_id in char_uuid:
                    return _decode_by_format(data, char_config, service_uuid, char_uuid)
    
    return None


def _decode_by_format(data: bytes, char_config: Dict[str, Any], 
                      service_uuid: str, char_uuid: str) -> Optional[Dict[str, Any]]:
    """
    Decode characteristic data based on format specification.
    
    Args:
        data: Raw data
        char_config: Characteristic configuration
        service_uuid: Service UUID for custom decoders
        char_uuid: Characteristic UUID for custom decoders
        
    Returns:
        Decoded data dictionary
    """
    if not data:
        return None
    
    format_type = char_config.get('format')
    name = char_config.get('name')
    unit = char_config.get('unit', '')
    scale = char_config.get('scale', 1.0)
    
    # Handle custom formats
    if format_type == 'custom':
        return _decode_custom_format(data, service_uuid, char_uuid, name, unit)
    
    # Standard formats
    if format_type == 'uint8' and len(data) >= 1:
        value = data[0] * scale
        return {'type': name, 'value': f'{value}{unit}', 'raw': value}
    
    elif format_type == 'int16_le' and len(data) >= 2:
        value = int.from_bytes(data[:2], byteorder='little', signed=True) * scale
        return {'type': name, 'value': f'{value}{unit}', 'raw': value}
    
    elif format_type == 'uint16_le' and len(data) >= 2:
        value = int.from_bytes(data[:2], byteorder='little', signed=False) * scale
        return {'type': name, 'value': f'{value}{unit}', 'raw': value}
    
    elif format_type == 'uint32_le' and len(data) >= 4:
        value = int.from_bytes(data[:4], byteorder='little', signed=False) * scale
        return {'type': name, 'value': f'{value}{unit}', 'raw': value}
    
    elif format_type == 'string':
        decoded = try_decode_string(data)
        if decoded:
            return {'type': name, 'value': decoded, 'raw': decoded}
    
    return None


def _decode_custom_format(data: bytes, service_uuid: str, char_uuid: str, 
                          name: str, unit: str) -> Optional[Dict[str, Any]]:
    """
    Decode custom format characteristics (Heart Rate, RSC, etc.).
    
    Args:
        data: Raw data
        service_uuid: Service UUID
        char_uuid: Characteristic UUID
        name: Characteristic name
        unit: Unit of measurement
        
    Returns:
        Decoded data dictionary
    """
    # Heart Rate Measurement (0x2a37)
    if '2a37' in char_uuid and len(data) >= 2:
        flags = data[0]
        hr_format = flags & 0x01
        if hr_format == 0:  # uint8
            hr = data[1]
        else:  # uint16
            hr = int.from_bytes(data[1:3], byteorder='little')
        return {'type': name, 'value': f'{hr} {unit}', 'raw': hr}
    
    # Running Speed and Cadence (0x2a53)
    elif '2a53' in char_uuid and len(data) >= 4:
        flags = data[0]
        speed = int.from_bytes(data[1:3], byteorder='little') / 256.0  # m/s
        cadence = data[3]  # steps/min
        return {
            'type': name,
            'value': f'{speed:.2f} m/s, {cadence} spm',
            'raw': {'speed': speed, 'cadence': cadence}
        }
    
    return None


def get_mac_vendor(mac_address: str) -> Optional[str]:
    """
    Get vendor name from MAC address OUI.
    
    Args:
        mac_address: MAC address string
        
    Returns:
        Vendor name or None
    """
    config = get_config()
    oui_map = config.get_oui_vendors()
    
    # Extract first 3 bytes (OUI)
    mac_upper = mac_address.upper()
    oui = mac_upper[:8]  # Format: XX:XX:XX
    
    return oui_map.get(oui)


def get_company_from_manufacturer_data(manufacturer_data: Dict[int, bytes]) -> Optional[str]:
    """
    Get company name from manufacturer data company ID.
    
    Args:
        manufacturer_data: Dictionary of company IDs to data
        
    Returns:
        Company name or None
    """
    if not manufacturer_data:
        return None
    
    config = get_config()
    company_ids = config.get_company_ids()
    
    # Get first company ID
    company_id = next(iter(manufacturer_data.keys()))
    company_str = str(company_id)
    
    company_info = company_ids.get(company_str)
    if company_info:
        return company_info.get('name')
    
    return None


def decode_samsung_data(data: bytes) -> Optional[Dict[str, Any]]:
    """
    Decode Samsung-specific manufacturer data.
    
    Args:
        data: Samsung manufacturer data
        
    Returns:
        Decoded Samsung info
    """
    if len(data) < 4:
        return None
    
    result = {}
    
    # Samsung beacon type
    beacon_type = data[0]
    if beacon_type == 0x01:
        result['type'] = 'SmartTag'
    elif beacon_type == 0x02:
        result['type'] = 'Galaxy Buds'
    
    # Battery level (if present)
    if len(data) >= 4 and data[1] == 0x01:
        battery = data[3]
        if 0 <= battery <= 100:
            result['battery'] = battery
    
    return result if result else None


def decode_hp_printer_data(advertisement_data) -> Optional[Dict[str, Any]]:
    """
    Decode HP printer-specific data from advertisements.
    
    Args:
        advertisement_data: BLE advertisement data object
        
    Returns:
        HP printer info dictionary or None
    """
    result = {}
    
    # Check service data for FDF7 (HP printer service)
    if hasattr(advertisement_data, 'service_data'):
        for uuid, data in advertisement_data.service_data.items():
            uuid_str = str(uuid).upper()
            if 'FDF7' in uuid_str:
                result['service_uuid'] = 'FDF7'
                result['hp_data'] = bytes_to_hex(data)
                
                # Try to extract IP address
                if len(data) >= 4:
                    ip = try_decode_ip_address(data[:4])
                    if ip:
                        result['ip_address'] = ip
    
    return result if result else None

