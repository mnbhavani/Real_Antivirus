"""
Logging System for Antivirus Operations
"""

import logging
import os
from datetime import datetime
from pathlib import Path


class AntivirusLogger:
    """
    Centralized logging system for antivirus operations
    """
    
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Setup main logger
        self.logger = logging.getLogger('Antivirus')
        self.logger.setLevel(logging.DEBUG)
        
        # Prevent duplicate handlers
        if not self.logger.handlers:
            # File handler
            log_file = self.log_dir / f"antivirus_{datetime.now().strftime('%Y%m%d')}.log"
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.DEBUG)
            
            # Console handler
            console_handler = logging.StreamHandler()
            console_handler.setLevel(logging.INFO)
            
            # Formatter
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            
            file_handler.setFormatter(formatter)
            console_handler.setFormatter(formatter)
            
            self.logger.addHandler(file_handler)
            self.logger.addHandler(console_handler)
    
    def log_scan_start(self, scan_type: str, target: str):
        """Log scan start"""
        self.logger.info(f"Scan started: {scan_type} - Target: {target}")
    
    def log_scan_complete(self, scan_type: str, stats: dict):
        """Log scan completion"""
        self.logger.info(
            f"Scan completed: {scan_type} - "
            f"Files scanned: {stats.get('files_scanned', 0)}, "
            f"Threats found: {stats.get('threats_found', 0)}"
        )
    
    def log_threat_detected(self, file_path: str, threat_name: str, severity: str):
        """Log threat detection"""
        self.logger.warning(
            f"THREAT DETECTED - File: {file_path}, "
            f"Threat: {threat_name}, Severity: {severity}"
        )
    
    def log_quarantine(self, file_path: str, quarantine_path: str):
        """Log file quarantine"""
        self.logger.info(
            f"File quarantined - Original: {file_path}, "
            f"Quarantine: {quarantine_path}"
        )
    
    def log_restore(self, file_path: str):
        """Log file restoration"""
        self.logger.info(f"File restored: {file_path}")
    
    def log_delete(self, file_path: str):
        """Log file deletion"""
        self.logger.info(f"File permanently deleted: {file_path}")
    
    def log_error(self, message: str, exception: Exception = None):
        """Log error"""
        if exception:
            self.logger.error(f"{message}: {str(exception)}", exc_info=True)
        else:
            self.logger.error(message)
    
    def log_info(self, message: str):
        """Log info message"""
        self.logger.info(message)
    
    def log_debug(self, message: str):
        """Log debug message"""
        self.logger.debug(message)




