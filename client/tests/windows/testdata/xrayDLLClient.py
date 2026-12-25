import ctypes
from pathlib import Path
import sys


def main():
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RuntimeError("The Xray DLL helper requires 64-bit Python")
    dll_path, config_path = map(Path, sys.argv[1:])
    dll = ctypes.CDLL(str(dll_path), winmode=0x00000100 | 0x00000800)
    configure = dll.amnezia_xray_configure
    configure.argtypes = [ctypes.c_char_p]
    configure.restype = ctypes.c_void_p
    dll.amnezia_xray_free.argtypes = [ctypes.c_void_p]
    dll.amnezia_xray_free.restype = None
    for call in (dll.amnezia_xray_start, dll.amnezia_xray_stop):
        call.argtypes = []
        call.restype = ctypes.c_void_p

    def check(error, phase):
        if error:
            dll.amnezia_xray_free(error)
            raise RuntimeError(f"Amnezia Xray DLL failed during {phase}")

    configuration = config_path.read_bytes()
    if not configuration or b"\0" in configuration:
        raise RuntimeError("Invalid synthetic Xray profile")
    check(configure(configuration), "configuration")
    check(dll.amnezia_xray_start(), "startup")
    try:
        sys.stdin.buffer.read()
    finally:
        check(dll.amnezia_xray_stop(), "shutdown")


if __name__ == "__main__":
    main()
