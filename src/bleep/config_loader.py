"""
Configuration loader for Bleep.
Loads all configuration files from the config directory.
"""
import json
import os
from typing import Dict, Any
from pathlib import Path


class ConfigLoader:
    """Loads and manages configuration from JSON files."""
    
    def __init__(self, config_dir: str = None):
        """
        Initialize the config loader.
        
        Args:
            config_dir: Path to configuration directory. If None, uses default.
        """
        if config_dir is None:
            # Default to config/ directory relative to project root
            project_root = Path(__file__).parent.parent.parent
            config_dir = project_root / 'config'
        
        self.config_dir = Path(config_dir)
        self._configs = {}
        self._load_all_configs()
    
    def _load_all_configs(self) -> None:
        """Load all JSON config files from the config directory."""
        config_files = {
            'app': 'app_config.json',
            'oui_vendors': 'oui_vendors.json',
            'company_ids': 'company_ids.json',
            'standard_services': 'standard_services.json',
            'device_detection': 'device_detection.json'
        }
        
        for key, filename in config_files.items():
            filepath = self.config_dir / filename
            if filepath.exists():
                with open(filepath, 'r', encoding='utf-8') as f:
                    self._configs[key] = json.load(f)
            else:
                print(f"Warning: Config file not found: {filepath}")
                self._configs[key] = {}
    
    def get(self, *keys: str, default: Any = None) -> Any:
        """
        Get a configuration value using dot notation.
        
        Args:
            *keys: Configuration keys (e.g., 'app', 'version' for app.version)
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        
        Example:
            config.get('app', 'version')  # Gets app_config['app']['version']
        """
        value = self._configs
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        return value
    
    def get_oui_vendors(self) -> Dict[str, str]:
        """Get MAC OUI to vendor mappings."""
        return self.get('oui_vendors', 'mappings', default={})
    
    def get_company_ids(self) -> Dict[str, Dict[str, str]]:
        """Get Bluetooth company ID mappings."""
        return self.get('company_ids', 'mappings', default={})
    
    def get_standard_services(self) -> Dict[str, Any]:
        """Get standard GATT services configuration."""
        return self.get('standard_services', 'services', default={})
    
    def get_device_detection_rules(self) -> Dict[str, Any]:
        """Get device type detection rules."""
        return self._configs.get('device_detection', {})
    
    def get_app_config(self, key: str = None, default: Any = None) -> Any:
        """
        Get application configuration.
        
        Args:
            key: Optional specific config key
            default: Default value if not found
            
        Returns:
            Full app config or specific value
        """
        if key:
            return self.get('app', key, default=default)
        return self._configs.get('app', {})


# Global config instance
_config_instance = None


def get_config() -> ConfigLoader:
    """Get the global config instance (singleton pattern)."""
    global _config_instance
    if _config_instance is None:
        _config_instance = ConfigLoader()
    return _config_instance

