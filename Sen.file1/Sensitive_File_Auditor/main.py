"""CLI entry point retained for the original project workflow."""
from pathlib import Path
from scanner import scan_directory

if __name__ == "__main__":
    folder=Path(__file__).resolve().parent/"sample_files"
    results=scan_directory(folder)
    print(f"SENSITIVE FILE AUDITOR | {folder}")
    print(f"Potential findings: {len(results)}")
    for item in results:
        print(f"\n{item['file']} | line {item['line']} | {item['type']} | {item['severity']}")
        print(f"Detected value: {item['value']}")
