"""
Real-time File System Monitor
Monitors file system changes and scans new/modified files
"""

import os
import time
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from typing import Callable, Optional
from antivirus_engine import AntivirusEngine
from quarantine_manager import QuarantineManager


class AntivirusEventHandler(FileSystemEventHandler):
    """
    Event handler for file system monitoring
    """
    
    def __init__(self, scan_callback: Callable):
        super().__init__()
        self.scan_callback = scan_callback
        self.pending_scans = {}
        self.scan_delay = 2  # Wait 2 seconds before scanning (avoid rapid re-scans)
    
    def on_created(self, event):
        """Handle file creation"""
        if not event.is_directory:
            self._schedule_scan(event.src_path)
    
    def on_modified(self, event):
        """Handle file modification"""
        if not event.is_directory:
            self._schedule_scan(event.src_path)
    
    def on_moved(self, event):
        """Handle file move/rename"""
        if not event.is_directory:
            if event.dest_path:
                self._schedule_scan(event.dest_path)
            else:
                self._schedule_scan(event.src_path)
    
    def _schedule_scan(self, file_path: str):
        """Schedule a file for scanning (with delay to avoid rapid re-scans)"""
        current_time = time.time()
        
        # Update or add scan schedule
        self.pending_scans[file_path] = current_time + self.scan_delay
        
        # Check if it's time to scan
        if file_path in self.pending_scans:
            scan_time = self.pending_scans[file_path]
            if current_time >= scan_time:
                self.scan_callback(file_path)
                del self.pending_scans[file_path]


class RealTimeMonitor:
    """
    Real-time file system monitor for antivirus protection
    """
    
    def __init__(self, antivirus_engine: AntivirusEngine, 
                 quarantine_manager: QuarantineManager):
        self.engine = antivirus_engine
        self.quarantine = quarantine_manager
        self.observer = None
        self.monitoring = False
        self.scanned_files = set()
        self.threat_callback = None
    
    def start_monitoring(self, path: str, threat_callback: Optional[Callable] = None):
        """
        Start monitoring a directory for file changes
        
        Args:
            path: Directory path to monitor
            threat_callback: Optional callback function called when threat is detected
        """
        if self.monitoring:
            self.stop_monitoring()
        
        self.threat_callback = threat_callback
        
        event_handler = AntivirusEventHandler(self._scan_file)
        self.observer = Observer()
        self.observer.schedule(event_handler, path, recursive=True)
        self.observer.start()
        self.monitoring = True
        
        return True
    
    def stop_monitoring(self):
        """Stop file system monitoring"""
        if self.observer and self.monitoring:
            self.observer.stop()
            self.observer.join()
            self.monitoring = False
    
    def _scan_file(self, file_path: str):
        """Scan a file and handle threats"""
        try:
            # Skip if recently scanned
            if file_path in self.scanned_files:
                return
            
            # Skip system files and directories
            if not os.path.isfile(file_path):
                return
            
            # Only scan executable and script files
            ext = Path(file_path).suffix.lower()
            scan_extensions = ['.exe', '.dll', '.bat', '.cmd', '.scr', 
                              '.vbs', '.js', '.jar', '.com', '.pif', '.msi']
            
            if ext not in scan_extensions:
                return
            
            # Scan the file
            result = self.engine.scan_file(file_path)
            
            # Mark as scanned
            self.scanned_files.add(file_path)
            
            # Handle threat
            if result.get('threat_detected'):
                self._handle_threat(file_path, result)
        
        except Exception as e:
            print(f"Error scanning file {file_path}: {e}")
    
    def _handle_threat(self, file_path: str, scan_result: dict[str, str]):
        """Handle detected threat by quarantining"""
        try:
            # Quarantine the file
            quarantine_result = self.quarantine.quarantine_file(
                file_path,
                scan_result.get('name', 'Unknown Threat'),
                scan_result.get('hash', '')
            )
            
            if quarantine_result.get('success'):
                threat_info = {
                    'file_path': file_path,
                    'threat_name': scan_result.get('name'),
                    'severity': scan_result.get('severity'),
                    'quarantine_path': quarantine_result.get('quarantine_path')
                }
                
                # Call threat callback if provided
                if self.threat_callback:
                    self.threat_callback(threat_info)
                
                print(f"THREAT DETECTED AND QUARANTINED: {file_path}")
            else:
                print(f"Failed to quarantine threat: {file_path}")
        
        except Exception as e:
            print(f"Error handling threat: {e}")
    
    def is_monitoring(self) -> bool:
        """Check if monitoring is active"""
        return self.monitoring
    
    def add_monitored_path(self, path: str):
        """Add additional path to monitor"""
        if self.observer and self.monitoring:
            event_handler = AntivirusEventHandler(self._scan_file)
            self.observer.schedule(event_handler, path, recursive=True)
    
    def remove_monitored_path(self, path: str):
        """Remove a monitored path"""
        # Note: watchdog doesn't support removing individual watches easily
        # This would require recreating the observer
        pass




