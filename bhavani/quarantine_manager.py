"""
Quarantine System for isolating and managing detected threats
"""

import os
import shutil
import json
import sqlite3
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional


class QuarantineManager:
    """
    Manages quarantine operations for detected malware
    """
    
    def __init__(self, quarantine_dir: str = "quarantine", db_path: str = "antivirus_db.db"):
        self.quarantine_dir = Path(quarantine_dir)
        self.db_path = db_path
        self.quarantine_dir.mkdir(exist_ok=True)
        
        # Create metadata subdirectory
        (self.quarantine_dir / "metadata").mkdir(exist_ok=True)
    
    def quarantine_file(self, file_path: str, threat_name: str, 
                       threat_hash: str) -> Dict:
        """
        Move a detected threat to quarantine
        
        Returns:
            Dict with success status and quarantine path
        """
        try:
            source_path = Path(file_path)
            
            if not source_path.exists():
                return {'success': False, 'error': 'Source file does not exist'}
            
            # Generate unique quarantine filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = source_path.name
            quarantine_filename = f"{timestamp}_{filename}"
            quarantine_path = self.quarantine_dir / quarantine_filename
            
            # Move file to quarantine
            shutil.move(str(source_path), str(quarantine_path))
            
            # Create metadata
            metadata = {
                'original_path': str(source_path),
                'quarantine_path': str(quarantine_path),
                'threat_name': threat_name,
                'threat_hash': threat_hash,
                'quarantined_at': datetime.now().isoformat(),
                'file_size': os.path.getsize(quarantine_path)
            }
            
            # Save metadata
            metadata_path = self.quarantine_dir / "metadata" / f"{timestamp}_{filename}.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)
            
            # Update database
            self._update_quarantine_db(metadata)
            
            return {
                'success': True,
                'quarantine_path': str(quarantine_path),
                'metadata': metadata
            }
        
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def restore_file(self, quarantine_filename: str) -> Dict:
        """
        Restore a file from quarantine to its original location
        """
        try:
            quarantine_path = self.quarantine_dir / quarantine_filename
            
            if not quarantine_path.exists():
                return {'success': False, 'error': 'Quarantine file does not exist'}
            
            # Find metadata
            metadata_path = self._find_metadata(quarantine_filename)
            if not metadata_path:
                return {'success': False, 'error': 'Metadata not found'}
            
            with open(metadata_path, 'r') as f:
                metadata = json.load(f)
            
            original_path = Path(metadata['original_path'])
            
            # Create parent directory if it doesn't exist
            original_path.parent.mkdir(parents=True, exist_ok=True)
            
            # Restore file
            shutil.move(str(quarantine_path), str(original_path))
            
            # Remove metadata
            metadata_path.unlink()
            
            # Update database
            self._remove_from_db(quarantine_filename)
            
            return {
                'success': True,
                'restored_path': str(original_path)
            }
        
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def delete_file(self, quarantine_filename: str) -> Dict:
        """
        Permanently delete a quarantined file
        """
        try:
            quarantine_path = self.quarantine_dir / quarantine_filename
            
            if not quarantine_path.exists():
                return {'success': False, 'error': 'Quarantine file does not exist'}
            
            # Delete file
            quarantine_path.unlink()
            
            # Delete metadata
            metadata_path = self._find_metadata(quarantine_filename)
            if metadata_path:
                metadata_path.unlink()
            
            # Update database
            self._remove_from_db(quarantine_filename)
            
            return {'success': True}
        
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def list_quarantined_files(self) -> List[Dict]:
        """
        List all files in quarantine
        """
        quarantined_files = []
        
        # Load from metadata directory
        metadata_dir = self.quarantine_dir / "metadata"
        
        for metadata_file in metadata_dir.glob("*.json"):
            try:
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
                    
                # Check if file still exists
                quarantine_path = Path(metadata['quarantine_path'])
                if quarantine_path.exists():
                    metadata['file_size'] = os.path.getsize(quarantine_path)
                    quarantined_files.append(metadata)
            except Exception:
                continue
        
        # Sort by quarantine time (newest first)
        quarantined_files.sort(key=lambda x: x.get('quarantined_at', ''), reverse=True)
        
        return quarantined_files
    
    def get_quarantine_stats(self) -> Dict:
        """
        Get statistics about quarantined files
        """
        files = self.list_quarantined_files()
        total_size = sum(f.get('file_size', 0) for f in files)
        
        return {
            'total_files': len(files),
            'total_size': total_size,
            'total_size_mb': round(total_size / (1024 * 1024), 2)
        }
    
    def _find_metadata(self, quarantine_filename: str) -> Optional[Path]:
        """Find metadata file for a quarantined file"""
        metadata_dir = self.quarantine_dir / "metadata"
        
        for metadata_file in metadata_dir.glob("*.json"):
            try:
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)
                    if Path(metadata['quarantine_path']).name == quarantine_filename:
                        return metadata_file
            except Exception:
                continue
        
        return None
    
    def _update_quarantine_db(self, metadata: Dict):
        """Update database with quarantine information"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS quarantine (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                threat_name TEXT,
                threat_hash TEXT,
                quarantined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                restored_at TIMESTAMP,
                deleted_at TIMESTAMP
            )
        ''')
        
        cursor.execute('''
            INSERT INTO quarantine 
            (original_path, quarantine_path, threat_name, threat_hash, quarantined_at)
            VALUES (?, ?, ?, ?, ?)
        ''', (metadata['original_path'], metadata['quarantine_path'],
              metadata['threat_name'], metadata['threat_hash'],
              metadata['quarantined_at']))
        
        conn.commit()
        conn.close()
    
    def _remove_from_db(self, quarantine_filename: str):
        """Mark file as restored or deleted in database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            UPDATE quarantine
            SET deleted_at = CURRENT_TIMESTAMP
            WHERE quarantine_path LIKE ?
        ''', (f"%{quarantine_filename}",))
        
        conn.commit()
        conn.close()




