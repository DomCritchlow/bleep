"""
Device type detection and identification.
"""
import re
from typing import Optional, Dict, Any, List
from .config_loader import get_config
from .decoders import get_mac_vendor, get_company_from_manufacturer_data


def guess_device_type(service_uuids: List[str], manufacturer_data: Dict[int, bytes], 
                      device_name: str = None) -> Optional[str]:
    """
    Guess device type based on service UUIDs, manufacturer data, and device name.
    
    Args:
        service_uuids: List of advertised service UUIDs
        manufacturer_data: Manufacturer-specific data
        device_name: Device name (if available)
        
    Returns:
        Device type string or None
    """
    config = get_config()
    detection_rules = config.get_device_detection_rules()
    
    # Check service UUID patterns first
    if service_uuids:
        service_patterns = detection_rules.get('service_uuid_patterns', {})
        for uuid in service_uuids:
            uuid_str = str(uuid).lower().replace('-', '')
            for pattern, device_type in service_patterns.items():
                pattern_clean = pattern.lower().replace('-', '')
                if pattern_clean in uuid_str:
                    return device_type
    
    # Check manufacturer-specific detection
    if manufacturer_data:
        device_type = guess_device_type_from_manufacturer_data(manufacturer_data)
        if device_type:
            return device_type
    
    # Check name patterns
    if device_name:
        name_patterns = detection_rules.get('name_patterns', {}).get('patterns', [])
        for pattern_rule in name_patterns:
            regex = pattern_rule.get('regex')
            device_type = pattern_rule.get('type')
            if regex and re.match(regex, device_name, re.IGNORECASE):
                return device_type
    
    return None


def guess_device_type_from_manufacturer_data(manufacturer_data: Dict[int, bytes]) -> Optional[str]:
    """
    Guess device type from manufacturer-specific data.
    
    Args:
        manufacturer_data: Dictionary of company IDs to data
        
    Returns:
        Device type string or None
    """
    if not manufacturer_data:
        return None
    
    config = get_config()
    detection_rules = config.get_device_detection_rules()
    
    # Get manufacturer patterns
    manufacturer_patterns = detection_rules.get('manufacturer_patterns', {})
    
    # Check for Apple devices
    if 76 in manufacturer_data:  # Apple company ID
        data = manufacturer_data[76]
        if len(data) >= 1:
            first_byte = data[0]
            apple_patterns = manufacturer_patterns.get('apple', {}).get('first_byte_detection', {})
            hex_key = f'0x{first_byte:02x}'
            if hex_key in apple_patterns:
                return apple_patterns[hex_key]
    
    # Check for Samsung devices
    if 117 in manufacturer_data:  # Samsung company ID
        data = manufacturer_data[117]
        if len(data) >= 1:
            beacon_type = f'{data[0]:02x}'
            samsung_patterns = manufacturer_patterns.get('samsung', {}).get('beacon_types', {})
            if beacon_type in samsung_patterns:
                return samsung_patterns[beacon_type]
    
    return None


def detect_movement(device_id: str, current_rssi: int, rssi_history: Dict[str, List[int]]) -> str:
    """
    Detect device movement based on RSSI variations.
    
    Args:
        device_id: Device identifier
        current_rssi: Current RSSI value
        rssi_history: Dictionary of device ID to RSSI history
        
    Returns:
        Movement status: 'Moving', 'Maybe moving', or 'Stationary'
    """
    config = get_config()
    history_size = config.get('scanner', 'rssi_history_size', default=10)
    movement_threshold = config.get('scanner', 'movement_threshold', default=5)
    stationary_threshold = config.get('scanner', 'stationary_threshold', default=2)
    
    # Initialize or update RSSI history
    if device_id not in rssi_history:
        rssi_history[device_id] = []
    
    rssi_history[device_id].append(current_rssi)
    
    # Keep only recent history
    if len(rssi_history[device_id]) > history_size:
        rssi_history[device_id] = rssi_history[device_id][-history_size:]
    
    # Need at least 5 readings to detect movement
    if len(rssi_history[device_id]) < 5:
        return 'Unknown'
    
    # Calculate RSSI variance
    values = rssi_history[device_id]
    mean_rssi = sum(values) / len(values)
    variance = sum((x - mean_rssi) ** 2 for x in values) / len(values)
    std_dev = variance ** 0.5
    
    # Classify movement
    if std_dev >= movement_threshold:
        return 'Moving'
    elif std_dev >= stationary_threshold:
        return 'Maybe moving'
    else:
        return 'Stationary'


def get_distance_estimate(rssi: int, tx_power: int = -59) -> str:
    """
    Estimate distance to device based on RSSI.
    
    Args:
        rssi: Received Signal Strength Indicator
        tx_power: Transmit power at 1 meter (default: -59 dBm)
        
    Returns:
        Distance estimate string
    """
    config = get_config()
    path_loss_exponent = config.get('distance_estimation', 'path_loss_exponent', default=2.0)
    ranges = config.get('distance_estimation', 'ranges', default={})
    
    # Calculate distance using path loss formula
    # d = 10 ^ ((TxPower - RSSI) / (10 * n))
    # where n is the path loss exponent (typically 2-4 for indoor)
    
    if rssi == 0:
        return 'Unknown'
    
    distance = 10 ** ((tx_power - rssi) / (10 * path_loss_exponent))
    
    # Categorize distance
    immediate_range = ranges.get('immediate', 1)
    near_range = ranges.get('near', 3)
    far_range = ranges.get('far', 10)
    
    if distance < immediate_range:
        return f'~{distance:.1f}m (Immediate)'
    elif distance < near_range:
        return f'~{distance:.1f}m (Near)'
    elif distance < far_range:
        return f'~{distance:.1f}m (Far)'
    else:
        return f'~{distance:.0f}m (Very Far)'


def is_connectable(advertisement_data) -> bool:
    """
    Determine if device is connectable from advertisement data.
    
    Args:
        advertisement_data: BLE advertisement data object
        
    Returns:
        True if device is connectable, False if beacon-only
    """
    # Default to connectable
    connectable = True
    
    # Check macOS platform_data for kCBAdvDataIsConnectable
    if hasattr(advertisement_data, 'platform_data'):
        if isinstance(advertisement_data.platform_data, tuple) and len(advertisement_data.platform_data) > 1:
            adv_dict = advertisement_data.platform_data[1]
            if isinstance(adv_dict, dict) and 'kCBAdvDataIsConnectable' in adv_dict:
                connectable = bool(adv_dict['kCBAdvDataIsConnectable'])
    
    return connectable

