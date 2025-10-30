"""
Advanced Operating System - Real Antivirus Engine
Core scanning engine with signature-based detection
"""

import os
import hashlib
import json
import sqlite3
from typing import List, Dict, Tuple
from pathlib import Path
import threading
import time


class AntivirusEngine:
    """
    Core antivirus engine with signature-based malware detection
    """
    
    def __init__(self, db_path: str = "antivirus_db.db"):
        self.db_path = db_path
        self.db_lock = threading.Lock()
        self.init_database()
        self.scan_stats = {
            'files_scanned': 0,
            'threats_found': 0,
            'files_cleaned': 0,
            'scan_start_time': None,
            'scan_end_time': None
        }
    
    def init_database(self):
        """Initialize the malware signature database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create malware signatures table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS malware_signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                md5_hash TEXT UNIQUE NOT NULL,
                sha256_hash TEXT,
                file_size INTEGER,
                severity TEXT,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create scan history table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                threat_name TEXT,
                threat_hash TEXT,
                action_taken TEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
        
        # Load default signatures
        self.load_default_signatures()
    
    def load_default_signatures(self):
        """Load default malware signatures into database"""
        default_signatures = [
            {
                'name': 'Test.Malware.001',
                'md5': '5d41402abc4b2a76b9719d911017c592',
                'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                'size': 0,
                'severity': 'High',
                'description': 'Test malware signature for demonstration'
            },
            {
                'name': 'Trojan.Generic.12345',
                'md5': '098f6bcd4621d373cade4e832627b4f6',
                'sha256': 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d',
                'size': 0,
                'severity': 'Critical',
                'description': 'Generic trojan detection'
            }
        ]
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        for sig in default_signatures:
            try:
                cursor.execute('''
                    INSERT OR IGNORE INTO malware_signatures 
                    (name, md5_hash, sha256_hash, file_size, severity, description)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (sig['name'], sig['md5'], sig['sha256'], sig['size'], 
                      sig['severity'], sig['description']))
            except sqlite3.IntegrityError:
                pass  # Signature already exists
        
        conn.commit()
        conn.close()
    
    def calculate_file_hash(self, file_path: str, hash_type: str = 'md5') -> str:
        """Calculate hash of a file"""
        try:
            hash_obj = hashlib.md5() if hash_type == 'md5' else hashlib.sha256()
            
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)
            
            return hash_obj.hexdigest()
        except Exception as e:
            return None
    
    def check_signature(self, file_hash: str) -> Dict:
        """Check if file hash matches any known malware signature"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT name, md5_hash, sha256_hash, severity, description
            FROM malware_signatures
            WHERE md5_hash = ? OR sha256_hash = ?
        ''', (file_hash, file_hash))
        
        result = cursor.fetchone()
        conn.close()
        
        if result:
            return {
                'threat_detected': True,
                'name': result[0],
                'hash': result[1] or result[2],
                'severity': result[3],
                'description': result[4]
            }
        
        return {'threat_detected': False}
    
    def scan_file(self, file_path: str) -> Dict:
        """Scan a single file for malware"""
        try:
            if not os.path.exists(file_path):
                return {'error': 'File does not exist'}
            
            if not os.path.isfile(file_path):
                return {'error': 'Path is not a file'}
            
            # Calculate file hash
            file_hash = self.calculate_file_hash(file_path, 'md5')
            if not file_hash:
                return {'error': 'Could not calculate file hash'}
            
            # Check against signatures
            result = self.check_signature(file_hash)
            
            # Log scan in history
            self.log_scan(file_path, result)
            
            return {
                'file_path': file_path,
                'hash': file_hash,
                **result
            }
        
        except Exception as e:
            return {'error': str(e)}
    
    def scan_directory(self, directory: str, recursive: bool = True, 
                       file_extensions: List[str] = None) -> List[Dict]:
        """Scan all files in a directory"""
        threats_found = []
        
        try:
            path = Path(directory)
            if not path.exists():
                return []
            
            # Default extensions to scan
            if file_extensions is None:
                file_extensions = ['.exe', '.dll', '.bat', '.cmd', '.scr', 
                                  '.vbs', '.js', '.jar', '.com', '.pif']
            
            # Reset stats
            self.scan_stats['scan_start_time'] = time.time()
            self.scan_stats['files_scanned'] = 0
            self.scan_stats['threats_found'] = 0
            
            if recursive:
                pattern = '**/*'
            else:
                pattern = '*'
            
            for file_path in path.glob(pattern):
                if file_path.is_file():
                    ext = file_path.suffix.lower()
                    if not file_extensions or ext in [e.lower() for e in file_extensions]:
                        self.scan_stats['files_scanned'] += 1
                        result = self.scan_file(str(file_path))
                        
                        if result.get('threat_detected'):
                            self.scan_stats['threats_found'] += 1
                            threats_found.append(result)
            
            self.scan_stats['scan_end_time'] = time.time()
            
        except Exception as e:
            print(f"Error scanning directory: {e}")
        
        return threats_found
    
    def log_scan(self, file_path: str, scan_result: Dict):
        """Log scan result to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        threat_name = scan_result.get('name', None)
        threat_hash = scan_result.get('hash', None)
        action = 'Threat detected' if scan_result.get('threat_detected') else 'Clean'
        
        cursor.execute('''
            INSERT INTO scan_history (file_path, threat_name, threat_hash, action_taken)
            VALUES (?, ?, ?, ?)
        ''', (file_path, threat_name, threat_hash, action))
        
        conn.commit()
        conn.close()
    
    def add_signature(self, name: str, md5_hash: str, sha256_hash: str = None,
                     severity: str = 'Medium', description: str = ''):
        """Add a new malware signature to the database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT INTO malware_signatures 
                (name, md5_hash, sha256_hash, file_size, severity, description)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (name, md5_hash, sha256_hash, 0, severity, description))
            
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False  # Signature already exists
        finally:
            conn.close()
    
    def get_scan_history(self, limit: int = 100) -> List[Dict]:
        """Retrieve scan history from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT file_path, threat_name, threat_hash, action_taken, scanned_at
            FROM scan_history
            ORDER BY scanned_at DESC
            LIMIT ?
        ''', (limit,))
        
        results = []
        for row in cursor.fetchall():
            results.append({
                'file_path': row[0],
                'threat_name': row[1],
                'threat_hash': row[2],
                'action_taken': row[3],
                'scanned_at': row[4]
            })
        
        conn.close()
        return results
    
    def get_statistics(self) -> Dict:
        """Get scanning statistics"""
        scan_duration = 0
        if self.scan_stats['scan_start_time'] and self.scan_stats['scan_end_time']:
            scan_duration = self.scan_stats['scan_end_time'] - self.scan_stats['scan_start_time']
        
        return {
            **self.scan_stats,
            'scan_duration': scan_duration
        }




