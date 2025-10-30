"""
Malware Signature Management System
"""

import sqlite3
from typing import List, Dict, Optional
from antivirus_engine import AntivirusEngine


class SignatureManager:
    """
    Advanced signature management for malware database
    """
    
    def __init__(self, engine: AntivirusEngine):
        self.engine = engine
        self.db_path = engine.db_path
    
    def list_all_signatures(self) -> List[Dict]:
        """List all malware signatures in the database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, name, md5_hash, sha256_hash, file_size, severity, description, created_at
            FROM malware_signatures
            ORDER BY created_at DESC
        ''')
        
        signatures = []
        for row in cursor.fetchall():
            signatures.append({
                'id': row[0],
                'name': row[1],
                'md5_hash': row[2],
                'sha256_hash': row[3],
                'file_size': row[4],
                'severity': row[5],
                'description': row[6],
                'created_at': row[7]
            })
        
        conn.close()
        return signatures
    
    def get_signature_by_hash(self, hash_value: str) -> Optional[Dict]:
        """Get signature by MD5 or SHA256 hash"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT id, name, md5_hash, sha256_hash, file_size, severity, description, created_at
            FROM malware_signatures
            WHERE md5_hash = ? OR sha256_hash = ?
        ''', (hash_value, hash_value))
        
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return {
                'id': row[0],
                'name': row[1],
                'md5_hash': row[2],
                'sha256_hash': row[3],
                'file_size': row[4],
                'severity': row[5],
                'description': row[6],
                'created_at': row[7]
            }
        
        return None
    
    def delete_signature(self, signature_id: int) -> bool:
        """Delete a malware signature"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('DELETE FROM malware_signatures WHERE id = ?', (signature_id,))
        
        deleted = cursor.rowcount > 0
        conn.commit()
        conn.close()
        
        return deleted
    
    def update_signature(self, signature_id: int, **kwargs) -> bool:
        """Update signature details"""
        allowed_fields = ['name', 'md5_hash', 'sha256_hash', 'file_size', 'severity', 'description']
        updates = {k: v for k, v in kwargs.items() if k in allowed_fields and v is not None}
        
        if not updates:
            return False
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        set_clause = ', '.join([f"{k} = ?" for k in updates.keys()])
        values = list(updates.values()) + [signature_id]
        
        cursor.execute(f'''
            UPDATE malware_signatures
            SET {set_clause}
            WHERE id = ?
        ''', values)
        
        updated = cursor.rowcount > 0
        conn.commit()
        conn.close()
        
        return updated
    
    def export_signatures(self, file_path: str) -> bool:
        """Export all signatures to a JSON file"""
        import json
        signatures = self.list_all_signatures()
        
        try:
            with open(file_path, 'w') as f:
                json.dump(signatures, f, indent=2)
            return True
        except Exception:
            return False
    
    def import_signatures(self, file_path: str) -> Dict:
        """Import signatures from a JSON file"""
        import json
        results = {
            'imported': 0,
            'failed': 0,
            'skipped': 0
        }
        
        try:
            with open(file_path, 'r') as f:
                signatures = json.load(f)
            
            for sig in signatures:
                try:
                    success = self.engine.add_signature(
                        sig.get('name', 'Unknown'),
                        sig.get('md5_hash', ''),
                        sig.get('sha256_hash'),
                        sig.get('severity', 'Medium'),
                        sig.get('description', '')
                    )
                    
                    if success:
                        results['imported'] += 1
                    else:
                        results['skipped'] += 1  # Already exists
                except Exception:
                    results['failed'] += 1
            
            return results
        except Exception:
            return results
    
    def get_statistics(self) -> Dict:
        """Get signature database statistics"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM malware_signatures')
        total = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM malware_signatures WHERE severity = ?', ('Critical',))
        critical = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM malware_signatures WHERE severity = ?', ('High',))
        high = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM malware_signatures WHERE severity = ?', ('Medium',))
        medium = cursor.fetchone()[0]
        
        cursor.execute('SELECT COUNT(*) FROM malware_signatures WHERE severity = ?', ('Low',))
        low = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'total_signatures': total,
            'critical': critical,
            'high': high,
            'medium': medium,
            'low': low
        }




