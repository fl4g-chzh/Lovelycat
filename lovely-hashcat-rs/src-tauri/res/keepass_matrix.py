# -*- coding: utf-8 -*-
# KeePass 组合凭据验证：使用 KeePass 兼容库直接尝试密码/密钥文件组合。
# 用法: python keepass_matrix.py <kdbx> [字典|--nodict] [keyfile] [--mode auto|password|composite|keyfile]
# 输出: JSON 到 stdout，便于 Tauri 前端消费。
import sys, json, time, warnings
from itertools import chain
warnings.filterwarnings('ignore')

def main():
    kdbx = sys.argv[1]
    dict_path = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith('--') else None
    keyfile = sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].startswith('--') else None
    mode = 'auto'
    if '--mode' in sys.argv:
        i = sys.argv.index('--mode')
        if i + 1 < len(sys.argv):
            mode = sys.argv[i + 1]
    if mode not in {'auto', 'password', 'composite', 'keyfile'}:
        print(json.dumps({"found": False, "error": "不支持的凭据方式: " + mode}))
        return
    if mode in {'composite', 'keyfile'} and not keyfile:
        print(json.dumps({"found": False, "error": "当前凭据方式需要密钥文件"}))
        return

    pwds = ['']
    if dict_path:
        try:
            pwds = open(dict_path, encoding='utf-8-sig').read().splitlines()
        except UnicodeDecodeError:
            pwds = open(dict_path, encoding='gbk', errors='replace').read().splitlines()
        pwds = [p for p in pwds if p is not None] or ['']
        if '' not in pwds: pwds.append('')  # 空密码也试

    from pykeepass import PyKeePass
    from pykeepass.exceptions import CredentialsError

    if mode == 'password':
        candidates = ((pw, None) for pw in pwds)
    elif mode == 'composite':
        candidates = ((pw, keyfile) for pw in pwds)
    elif mode == 'keyfile':
        candidates = iter([(None, keyfile)])
    elif keyfile:
        # 用户主动提供 keyfile 时，依次验证组合、仅 keyfile、仅密码。
        candidates = chain(
            ((pw, keyfile) for pw in pwds if pw != ''),
            [(None, keyfile)],
            ((pw, None) for pw in pwds),
        )
    else:
        candidates = ((pw, None) for pw in pwds)

    started = time.perf_counter()
    attempts = 0
    for pw, kf in candidates:
        attempts += 1
        try:
            PyKeePass(kdbx, password=pw, keyfile=kf)
            print(json.dumps({
                "found": True, "password": pw, "keyfile": kf,
                "attempts": attempts,
                "elapsedSeconds": round(time.perf_counter() - started, 3),
            }))
            return
        except CredentialsError:
            continue
        except Exception as exc:
            print(json.dumps({
                "found": False, "error": str(exc), "attempts": attempts,
                "elapsedSeconds": round(time.perf_counter() - started, 3),
            }))
            return
    print(json.dumps({
        "found": False, "password": None, "keyfile": None,
        "attempts": attempts,
        "elapsedSeconds": round(time.perf_counter() - started, 3),
    }))

if __name__ == '__main__':
    main()
