"""
Advanced Operating System - Real Antivirus
Main Entry Point
"""

import sys
import os
from antivirus_gui import AntivirusGUI
import tkinter as tk


def check_dependencies():
    """Check if required dependencies are installed"""
    try:
        import watchdog
        import psutil
        return True
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Please install requirements: pip install -r requirements.txt")
        return False


def main():
    """Main entry point for the antivirus application"""
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Create and run GUI
    root = tk.Tk()
    app = AntivirusGUI(root)
    
    try:
        root.mainloop()
    except KeyboardInterrupt:
        print("\nShutting down antivirus...")
        if app.monitoring_active:
            app.monitor.stop_monitoring()
        sys.exit(0)


if __name__ == "__main__":
    main()




