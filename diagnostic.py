import re

with open(r'c:\Users\me456\Downloads\hukex code\ROOM-SPAM\main_async.py', 'r', encoding='utf-8') as f:
    content = f.read()

match = re.search(r"dT = bytes\.fromhex\('([^']+)'\)", content)
if match:
    hex_str = match.group(1)
    dT = bytes.fromhex(hex_str)
    
    # Time
    time_match = re.search(br'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', dT)
    if time_match:
        print(f"TIME_STR: {time_match.group().decode()}")
        print(f"TIME_HEX: {time_match.group().hex()}")
    
    # Token
    token_marker = bytes.fromhex('ea0140')
    token_pos = dT.find(token_marker)
    if token_pos != -1:
        token_area = dT[token_pos + 3 : token_pos + 3 + 64]
        print(f"TOKEN_STR: {token_area.decode()}")
        print(f"TOKEN_HEX: {token_area.hex()}")

    # UID
    uid_marker = bytes.fromhex('b20120')
    uid_pos = dT.find(uid_marker)
    if uid_pos != -1:
        uid_area = dT[uid_pos + 3 : uid_pos + 3 + 32]
        print(f"UID_STR: {uid_area.decode()}")
        print(f"UID_HEX: {uid_area.hex()}")
