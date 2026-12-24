from pathlib import Path
import subprocess
import sys

for script in sorted(Path(__file__).resolve().with_name("plots").glob("*.py")):
    subprocess.run([sys.executable, str(script)], check=True)
