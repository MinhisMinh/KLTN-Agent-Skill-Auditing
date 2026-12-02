from pathlib import Path

config = Path("config.json")
text = config.read_text(encoding="utf-8")
