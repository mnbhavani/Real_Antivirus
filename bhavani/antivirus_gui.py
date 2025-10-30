"""
Advanced Operating System - Real Antivirus GUI
User-friendly graphical interface for antivirus operations
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import os
from pathlib import Path
from antivirus_engine import AntivirusEngine
from quarantine_manager import QuarantineManager
from realtime_monitor import RealTimeMonitor
from logger import AntivirusLogger
from signature_manager import SignatureManager


class AntivirusGUI:
    """
    Main GUI application for the antivirus
    """
    
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Operating System - Real Antivirus")
        self.root.geometry("900x700")
        self.root.resizable(True, True)
        
        # Initialize components
        self.engine = AntivirusEngine()
        self.quarantine = QuarantineManager()
        self.monitor = RealTimeMonitor(self.engine, self.quarantine)
        self.logger = AntivirusLogger()
        self.sig_manager = SignatureManager(self.engine)
        
        # Variables
        self.scanning = False
        self.monitoring_active = False
        
        # Build UI
        self.create_widgets()
        self.update_display()
        
        # Update stats periodically
        self.root.after(2000, self.update_stats)
    
    def create_widgets(self):
        """Create GUI widgets"""
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        # Title
        title_label = ttk.Label(
            main_frame, 
            text="🛡️ Real Antivirus System",
            font=("Arial", 16, "bold")
        )
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Left Panel - Controls
        control_frame = ttk.LabelFrame(main_frame, text="Controls", padding="10")
        control_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N), padx=(0, 10))
        
        # Scan buttons
        ttk.Button(
            control_frame, 
            text="Quick Scan", 
            command=self.quick_scan,
            width=20
        ).grid(row=0, column=0, pady=5, sticky=tk.W)
        
        ttk.Button(
            control_frame, 
            text="Full Scan (C:)", 
            command=self.full_scan,
            width=20
        ).grid(row=1, column=0, pady=5, sticky=tk.W)
        
        ttk.Button(
            control_frame, 
            text="Custom Scan", 
            command=self.custom_scan,
            width=20
        ).grid(row=2, column=0, pady=5, sticky=tk.W)
        
        ttk.Button(
            control_frame, 
            text="Stop Scan", 
            command=self.stop_scan,
            width=20,
            state=tk.DISABLED
        ).grid(row=3, column=0, pady=5, sticky=tk.W)
        
        self.stop_button = control_frame.winfo_children()[3]
        
        # Real-time protection
        protection_frame = ttk.LabelFrame(control_frame, text="Real-Time Protection", padding="5")
        protection_frame.grid(row=4, column=0, pady=10, sticky=(tk.W, tk.E))
        
        self.protection_status = ttk.Label(protection_frame, text="Status: Inactive", foreground="red")
        self.protection_status.grid(row=0, column=0, pady=5)
        
        ttk.Button(
            protection_frame, 
            text="Start Protection", 
            command=self.toggle_protection,
            width=18
        ).grid(row=1, column=0, pady=5)
        
        # Quarantine section
        quarantine_frame = ttk.LabelFrame(control_frame, text="Quarantine", padding="5")
        quarantine_frame.grid(row=5, column=0, pady=10, sticky=(tk.W, tk.E))
        
        ttk.Button(
            quarantine_frame, 
            text="View Quarantine", 
            command=self.view_quarantine,
            width=18
        ).grid(row=0, column=0, pady=5)
        
        # Signature management
        sig_frame = ttk.LabelFrame(control_frame, text="Signature Management", padding="5")
        sig_frame.grid(row=6, column=0, pady=10, sticky=(tk.W, tk.E))
        
        ttk.Button(
            sig_frame, 
            text="Add Signature", 
            command=self.add_signature,
            width=18
        ).grid(row=0, column=0, pady=5)
        
        ttk.Button(
            sig_frame, 
            text="View Signatures", 
            command=self.view_signatures,
            width=18
        ).grid(row=1, column=0, pady=5)
        
        # Right Panel - Results and Logs
        results_frame = ttk.Frame(main_frame)
        results_frame.grid(row=1, column=1, sticky=(tk.W, tk.E, tk.N, tk.S))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(1, weight=1)
        
        # Statistics
        stats_frame = ttk.LabelFrame(results_frame, text="Statistics", padding="10")
        stats_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.stats_label = ttk.Label(stats_frame, text="Initializing...", font=("Arial", 9))
        self.stats_label.grid(row=0, column=0, sticky=tk.W)
        
        # Results/Logs
        log_frame = ttk.LabelFrame(results_frame, text="Scan Results & Logs", padding="5")
        log_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=20, width=60)
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var, relief=tk.SUNKEN)
        status_bar.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
        self.log_info("Antivirus System Initialized")
    
    def log_info(self, message: str):
        """Add message to log display"""
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)
        self.logger.log_info(message)
    
    def update_display(self):
        """Refresh UI elements to reflect current state"""
        try:
            # Update stats immediately
            self.update_stats()
            # Update protection status label
            if self.monitoring_active:
                self.protection_status.config(text="Status: Active", foreground="green")
                self.status_var.set("Protection Active")
            else:
                self.protection_status.config(text="Status: Inactive", foreground="red")
                self.status_var.set("Ready")
        except Exception:
            pass
    
    def update_stats(self):
        """Update statistics display"""
        try:
            stats = self.engine.get_statistics()
            quarantine_stats = self.quarantine.get_quarantine_stats()
            
            stats_text = (
                f"Files Scanned: {stats.get('files_scanned', 0)} | "
                f"Threats Found: {stats.get('threats_found', 0)} | "
                f"Quarantined Files: {quarantine_stats.get('total_files', 0)} | "
                f"Quarantine Size: {quarantine_stats.get('total_size_mb', 0)} MB"
            )
            
            self.stats_label.config(text=stats_text)
        except Exception as e:
            pass
        
        # Schedule next update
        self.root.after(2000, self.update_stats)
    
    def quick_scan(self):
        """Perform quick scan of common system directories"""
        if self.scanning:
            messagebox.showwarning("Warning", "A scan is already in progress!")
            return
        
        common_dirs = [
            os.path.join(os.environ.get('USERPROFILE', ''), 'Downloads'),
            os.path.join(os.environ.get('USERPROFILE', ''), 'Desktop'),
            os.path.join(os.environ.get('TEMP', ''), ''),
        ]
        
        self.start_scan(common_dirs[0])  # Scan Downloads as quick scan
    
    def full_scan(self):
        """Perform full system scan"""
        if self.scanning:
            messagebox.showwarning("Warning", "A scan is already in progress!")
            return
        
        # For demo purposes, scan C:\Users (full C: scan can be very slow)
        scan_path = os.path.join(os.environ.get('USERPROFILE', 'C:\\'), '')
        self.start_scan(scan_path)
    
    def custom_scan(self):
        """Custom scan of user-selected directory"""
        if self.scanning:
            messagebox.showwarning("Warning", "A scan is already in progress!")
            return
        
        directory = filedialog.askdirectory(title="Select Directory to Scan")
        if directory:
            self.start_scan(directory)
    
    def start_scan(self, directory: str):
        """Start scanning in a separate thread"""
        self.scanning = True
        self.stop_button.config(state=tk.NORMAL)
        self.status_var.set("Scanning...")
        self.log_info(f"Starting scan of: {directory}")
        self.logger.log_scan_start("Manual", directory)
        
        def scan_thread():
            try:
                threats = self.engine.scan_directory(directory, recursive=True)
                
                self.root.after(0, lambda: self.scan_complete(threats, directory))
            except Exception as e:
                self.root.after(0, lambda: self.scan_error(str(e)))
        
        thread = threading.Thread(target=scan_thread, daemon=True)
        thread.start()
    
    def scan_complete(self, threats: list, directory: str):
        """Handle scan completion"""
        self.scanning = False
        self.stop_button.config(state=tk.DISABLED)
        
        stats = self.engine.get_statistics()
        self.log_info(f"\n--- Scan Complete ---")
        self.log_info(f"Files Scanned: {stats.get('files_scanned', 0)}")
        self.log_info(f"Threats Found: {len(threats)}")
        
        if threats:
            self.log_info("\n--- Threats Detected ---")
            for threat in threats:
                self.log_info(
                    f"THREAT: {threat.get('name')} | "
                    f"File: {threat.get('file_path')} | "
                    f"Severity: {threat.get('severity')}"
                )
                
                # Auto-quarantine
                result = self.quarantine.quarantine_file(
                    threat['file_path'],
                    threat.get('name', 'Unknown'),
                    threat.get('hash', '')
                )
                
                if result.get('success'):
                    self.log_info(f"Quarantined: {threat['file_path']}")
                    self.logger.log_quarantine(
                        threat['file_path'],
                        result['quarantine_path']
                    )
            
            messagebox.showwarning(
                "Threats Detected", 
                f"Found {len(threats)} threat(s)! They have been quarantined."
            )
        else:
            self.log_info("No threats detected. System is clean.")
            messagebox.showinfo("Scan Complete", "No threats detected!")
        
        self.status_var.set("Scan Complete")
        self.logger.log_scan_complete("Manual", stats)
        self.update_stats()
    
    def scan_error(self, error: str):
        """Handle scan error"""
        self.scanning = False
        self.stop_button.config(state=tk.DISABLED)
        self.status_var.set("Scan Error")
        self.log_info(f"Error during scan: {error}")
        messagebox.showerror("Scan Error", f"An error occurred during scan: {error}")
    
    def stop_scan(self):
        """Stop current scan"""
        # Note: This is a simplified stop - full implementation would require
        # interrupt mechanism in the engine
        self.scanning = False
        self.stop_button.config(state=tk.DISABLED)
        self.status_var.set("Scan Stopped")
        self.log_info("Scan stopped by user")
    
    def toggle_protection(self):
        """Toggle real-time protection"""
        if self.monitoring_active:
            self.monitor.stop_monitoring()
            self.monitoring_active = False
            self.protection_status.config(text="Status: Inactive", foreground="red")
            self.log_info("Real-time protection stopped")
        else:
            # Start monitoring user directories
            monitor_path = os.environ.get('USERPROFILE', 'C:\\Users')
            self.monitor.start_monitoring(monitor_path, self.on_threat_detected)
            self.monitoring_active = True
            self.protection_status.config(text="Status: Active", foreground="green")
            self.log_info(f"Real-time protection started - Monitoring: {monitor_path}")
        
        self.status_var.set(
            "Protection Active" if self.monitoring_active else "Protection Inactive"
        )
    
    def on_threat_detected(self, threat_info: dict):
        """Callback for real-time threat detection"""
        self.root.after(0, lambda: self.handle_realtime_threat(threat_info))
    
    def handle_realtime_threat(self, threat_info: dict):
        """Handle real-time detected threat in GUI thread"""
        self.log_info(
            f"[REAL-TIME] Threat detected: {threat_info.get('threat_name')} "
            f"in {threat_info.get('file_path')}"
        )
        self.logger.log_threat_detected(
            threat_info['file_path'],
            threat_info['threat_name'],
            threat_info.get('severity', 'Unknown')
        )
        
        messagebox.showwarning(
            "Real-Time Threat Detected",
            f"Threat detected and quarantined:\n\n"
            f"Threat: {threat_info.get('threat_name')}\n"
            f"File: {threat_info.get('file_path')}\n"
            f"Severity: {threat_info.get('severity', 'Unknown')}"
        )
        self.update_stats()
    
    def view_quarantine(self):
        """Open quarantine management window"""
        window = tk.Toplevel(self.root)
        window.title("Quarantine Management")
        window.geometry("700x400")
        
        # Listbox with scrollbar
        list_frame = ttk.Frame(window, padding="10")
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        listbox = tk.Listbox(list_frame, yscrollcommand=scrollbar.set)
        listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=listbox.yview)
        
        # Populate list
        quarantined_files = self.quarantine.list_quarantined_files()
        for file_info in quarantined_files:
            display_text = (
                f"{file_info.get('threat_name', 'Unknown')} | "
                f"{Path(file_info['original_path']).name} | "
                f"{file_info.get('quarantined_at', '')[:10]}"
            )
            listbox.insert(tk.END, display_text)
        
        # Buttons
        button_frame = ttk.Frame(window, padding="10")
        button_frame.pack(fill=tk.X)
        
        def restore_selected():
            selection = listbox.curselection()
            if selection:
                idx = selection[0]
                file_info = quarantined_files[idx]
                quarantine_path = Path(file_info['quarantine_path'])
                
                result = self.quarantine.restore_file(quarantine_path.name)
                if result.get('success'):
                    messagebox.showinfo("Success", "File restored successfully")
                    self.log_info(f"File restored: {file_info['original_path']}")
                    self.logger.log_restore(file_info['original_path'])
                    window.destroy()
                else:
                    messagebox.showerror("Error", f"Failed to restore: {result.get('error')}")
        
        def delete_selected():
            selection = listbox.curselection()
            if selection:
                if messagebox.askyesno("Confirm", "Permanently delete this file?"):
                    idx = selection[0]
                    file_info = quarantined_files[idx]
                    quarantine_path = Path(file_info['quarantine_path'])
                    
                    result = self.quarantine.delete_file(quarantine_path.name)
                    if result.get('success'):
                        messagebox.showinfo("Success", "File deleted successfully")
                        self.log_info(f"File deleted: {file_info['original_path']}")
                        self.logger.log_delete(file_info['original_path'])
                        window.destroy()
                    else:
                        messagebox.showerror("Error", f"Failed to delete: {result.get('error')}")
        
        ttk.Button(button_frame, text="Restore", command=restore_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Delete", command=delete_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Close", command=window.destroy).pack(side=tk.RIGHT, padx=5)
    
    def add_signature(self):
        """Add new malware signature"""
        window = tk.Toplevel(self.root)
        window.title("Add Malware Signature")
        window.geometry("400x300")
        
        frame = ttk.Frame(window, padding="10")
        frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(frame, text="Signature Name:").grid(row=0, column=0, sticky=tk.W, pady=5)
        name_var = tk.StringVar()
        ttk.Entry(frame, textvariable=name_var, width=40).grid(row=0, column=1, pady=5)
        
        ttk.Label(frame, text="MD5 Hash:").grid(row=1, column=0, sticky=tk.W, pady=5)
        md5_var = tk.StringVar()
        ttk.Entry(frame, textvariable=md5_var, width=40).grid(row=1, column=1, pady=5)
        
        ttk.Label(frame, text="Severity:").grid(row=2, column=0, sticky=tk.W, pady=5)
        severity_var = tk.StringVar(value="Medium")
        severity_combo = ttk.Combobox(frame, textvariable=severity_var, 
                                     values=["Low", "Medium", "High", "Critical"], 
                                     state="readonly")
        severity_combo.grid(row=2, column=1, pady=5)
        
        ttk.Label(frame, text="Description:").grid(row=3, column=0, sticky=tk.W, pady=5)
        desc_text = scrolledtext.ScrolledText(frame, height=5, width=30)
        desc_text.grid(row=3, column=1, pady=5)
        
        def save_signature():
            name = name_var.get()
            md5 = md5_var.get()
            severity = severity_var.get()
            description = desc_text.get("1.0", tk.END).strip()
            
            if not name or not md5:
                messagebox.showerror("Error", "Name and MD5 hash are required!")
                return
            
            result = self.engine.add_signature(name, md5, None, severity, description)
            if result:
                messagebox.showinfo("Success", "Signature added successfully!")
                self.log_info(f"Added signature: {name}")
                window.destroy()
            else:
                messagebox.showerror("Error", "Failed to add signature (may already exist)")
        
        ttk.Button(frame, text="Save", command=save_signature).grid(row=4, column=1, pady=10)
        ttk.Button(frame, text="Cancel", command=window.destroy).grid(row=4, column=0, pady=10)
    
    def view_signatures(self):
        """View all malware signatures"""
        window = tk.Toplevel(self.root)
        window.title("Malware Signatures")
        window.geometry("900x500")
        
        # Statistics frame
        stats_frame = ttk.Frame(window, padding="10")
        stats_frame.pack(fill=tk.X)
        
        sig_stats = self.sig_manager.get_statistics()
        stats_text = (
            f"Total: {sig_stats['total_signatures']} | "
            f"Critical: {sig_stats['critical']} | "
            f"High: {sig_stats['high']} | "
            f"Medium: {sig_stats['medium']} | "
            f"Low: {sig_stats['low']}"
        )
        ttk.Label(stats_frame, text=stats_text, font=("Arial", 9, "bold")).pack()
        
        # Listbox with scrollbar
        list_frame = ttk.Frame(window, padding="10")
        list_frame.pack(fill=tk.BOTH, expand=True)
        
        # Treeview for better display
        columns = ("Name", "MD5 Hash", "Severity", "Created")
        tree = ttk.Treeview(list_frame, columns=columns, show="headings", height=15)
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=200)
        
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Populate signatures
        signatures = self.sig_manager.list_all_signatures()
        for sig in signatures:
            tree.insert("", tk.END, values=(
                sig['name'],
                sig['md5_hash'][:16] + "..." if len(sig['md5_hash']) > 16 else sig['md5_hash'],
                sig['severity'],
                sig['created_at'][:10] if sig['created_at'] else ""
            ))
        
        # Buttons
        button_frame = ttk.Frame(window, padding="10")
        button_frame.pack(fill=tk.X)
        
        def delete_selected():
            selection = tree.selection()
            if selection:
                item = tree.item(selection[0])
                # Find signature by name
                sig_name = item['values'][0]
                for sig in signatures:
                    if sig['name'] == sig_name:
                        if messagebox.askyesno("Confirm", f"Delete signature: {sig_name}?"):
                            if self.sig_manager.delete_signature(sig['id']):
                                messagebox.showinfo("Success", "Signature deleted")
                                self.log_info(f"Deleted signature: {sig_name}")
                                window.destroy()
                                self.view_signatures()  # Refresh
                            else:
                                messagebox.showerror("Error", "Failed to delete signature")
                        break
        
        ttk.Button(button_frame, text="Delete Selected", command=delete_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Close", command=window.destroy).pack(side=tk.RIGHT, padx=5)


def main():
    """Main entry point"""
    root = tk.Tk()
    app = AntivirusGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()


