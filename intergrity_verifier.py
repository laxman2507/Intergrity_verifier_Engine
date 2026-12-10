# File: integrity_verifier.py
import hashlib, logging
from pathlib import Path

BASE_DIR = Path.cwd().resolve()
logging.basicConfig(filename='pipeline.log', level=logging.INFO)

def safe_verify_file(relative_path):
    target = (BASE_DIR / relative_path).resolve()

    if not str(target).startswith(str(BASE_DIR)):
        logging.error(f'[SECURITY ALERT] Path traversal attempt detected: {relative_path}')
        raise ValueError('Path traversal security violation!')

    if not target.exists():
        logging.warning(f'File not found: {target}')
        return None

    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    logging.info(f'Verified {target.name} | SHA256: {digest}')
    return digest

if __name__ == '__main__':
    tests = ['data/sample.csv', '../../etc/passwd', 'missing.txt']
    for path in tests:
        try:
            result = safe_verify_file(path)
            print(f'{path} -> {result if result else "File not found"}')
        except ValueError as e:
            print(f'{path} -> BLOCKED: {e}')