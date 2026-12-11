"""Optional native C/Python interoperability test (needs gcc/clang available)."""
import ctypes
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from gateway.ascon_aead128 import encrypt

@pytest.mark.parametrize('msglen', [0,1,3,15,16,17,31,32,33,90])
@pytest.mark.parametrize('adlen',[0,1,15,16,17,58])
def test_native_c_matches_python(tmp_path,msglen,adlen):
    gcc=shutil.which('gcc')
    if gcc is None:
        pytest.skip('GCC not installed on this machine')
    root=Path(__file__).parents[1]
    src=root/'esp32/main/ascon_aead128.c'
    lib=tmp_path/('ascon.dll' if sys.platform=='win32' else 'libascon.so')
    args=[gcc,'-std=c99','-O2','-shared',str(src),'-o',str(lib)]
    if sys.platform!='win32':args.insert(4,'-fPIC')
    subprocess.run(args,check=True,capture_output=True)
    dll=ctypes.CDLL(str(lib))
    dll.ascon_aead128_encrypt.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,
                                       ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p]
    key=bytes(range(16));nonce=bytes(range(16,32))
    ad=bytes(range(adlen));pt=bytes(range(msglen))
    expected=encrypt(key,nonce,ad,pt)
    out=ctypes.create_string_buffer(msglen+16)
    dll.ascon_aead128_encrypt(key,nonce,ad,adlen,pt,msglen,out)
    assert out.raw==expected
