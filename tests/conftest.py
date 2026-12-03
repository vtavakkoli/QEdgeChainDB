import os

# Explicit opt-in for isolated test processes only.
os.environ.setdefault('QEDGECHAIN_LAB_MODE', '1')
