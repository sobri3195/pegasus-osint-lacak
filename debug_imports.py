import sys
import os

print("Debug: Starting imports...")
try:
    from rich.console import Console
    print("Debug: Rich imported.")
    
    from core.network import get_ip_info
    print("Debug: Core.network imported.")
    
    from core.web import analyze_headers
    print("Debug: Core.web imported.")
    
    from core.analysis import file_hash_calculator
    print("Debug: Core.analysis imported.")

    print("Debug: All imports successful.")

except Exception as e:
    print(f"Debug: Import failed - {e}")
    import traceback
    traceback.print_exc()
