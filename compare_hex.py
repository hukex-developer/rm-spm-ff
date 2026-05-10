import re

def get_hex(filename):
    with open(filename, 'r', encoding='utf-8') as f:
        content = f.read()
    match = re.search(r"dT = bytes\.fromhex\('([^']+)'\)", content)
    if match:
        return match.group(1)
    # Also check self.dT for main.py
    match = re.search(r"self\.dT = bytes\.fromhex\('([^']+)'\)", content)
    if match:
        return match.group(1)
    return None

hex_async = get_hex(r'c:\Users\me456\Downloads\hukex code\ROOM-SPAM\main_async.py')
hex_sync = get_hex(r'c:\Users\me456\Downloads\hukex code\ROOM-SPAM\main.py')

if hex_async == hex_sync:
    print("Hex blobs match exactly")
else:
    print("Hex blobs differ!")
    print(f"Async length: {len(hex_async)}")
    print(f"Sync length: {len(hex_sync)}")
    # Find first difference
    for i in range(min(len(hex_async), len(hex_sync))):
        if hex_async[i] != hex_sync[i]:
            print(f"Difference at index {i}: Async={hex_async[i]}, Sync={hex_sync[i]}")
            print(f"Context Async: {hex_async[i-10:i+10]}")
            print(f"Context Sync: {hex_sync[i-10:i+10]}")
            break
